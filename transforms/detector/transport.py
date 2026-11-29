"""
Message transport for ShadowCheck transforms.

TRANSPORT=kafka (default) - consume/produce Kafka topics directly (SASL/SCRAM).
TRANSPORT=nats            - JetStream durable pull consumer + publish to a subject,
                            for use between Condense NATS connectors if a NATS
                            broker is available.

Both expose the same async interface:
    await t.start()
    batch = await t.fetch()            -> list[Incoming]
    await t.publish(dest, key, bytes)  dest = "main" or "challenge"
    remaining = await t.flush()        0 = everything published so far is confirmed delivered
    t.delivery_errors                  count of outputs the broker finally rejected
    await inc.ack()                    only after flush() confirmed the outputs derived from it
    await t.close()
"""

import asyncio
import os
import sys


def env(name, default=None, required=False):
    v = os.getenv(name, default)
    if required and not v:
        sys.exit(f"[transport] missing required env {name}")
    return v


class Incoming:
    __slots__ = ("data", "_ack")

    def __init__(self, data, ack):
        self.data = data
        self._ack = ack

    async def ack(self):
        if self._ack:
            await self._ack()


# ---------------------------------------------------------------- kafka

class KafkaTransport:
    def __init__(self):
        from confluent_kafka import Consumer, Producer
        proto = env("KAFKA_SECURITY_PROTOCOL", "SASL_PLAINTEXT").upper()
        if proto == "NONE":
            proto = "PLAINTEXT"
        base = {"bootstrap.servers": env("KAFKA_BOOTSTRAP_SERVERS", required=True),
                "security.protocol": proto,
                "client.id": env("KAFKA_CLIENT_ID", "shadowcheck-detector")}
        if proto.endswith("SSL") and env("KAFKA_CA_FILE"):
            base["ssl.ca.location"] = env("KAFKA_CA_FILE")     # production: SASL_SSL with the broker's CA
        if proto.startswith("SASL"):
            base["sasl.mechanism"] = env("KAFKA_SASL_MECHANISM", "SCRAM-SHA-512")
            base["sasl.username"] = env("KAFKA_USERNAME", required=True)
            base["sasl.password"] = env("KAFKA_PASSWORD", required=True)
        self.in_topic = env("INPUT_TOPIC", required=True)
        self.out_topic = env("OUTPUT_TOPIC", required=True)
        self.challenge_topic = env("CHALLENGE_TOPIC") or self.out_topic
        # optional extra outputs; unset = not published
        self.extra_topics = {"trusted": env("TRUSTED_TOPIC"), "quarantine": env("QUARANTINE_TOPIC")}
        self.consumer = Consumer({**base,
                                  "group.id": env("CONSUMER_GROUP", required=True),
                                  "auto.offset.reset": env("OFFSET_RESET", "latest"),
                                  "enable.auto.commit": True,
                                  "enable.auto.offset.store": False})
        # retries are internal to the client; an output only fails after delivery.timeout.ms
        prod = {**base, "linger.ms": 20, "acks": "all",
                "delivery.timeout.ms": int(env("DELIVERY_TIMEOUT_MS", "120000"))}
        # idempotent producer: no duplicates from client retries. Opt-in, because some managed brokers
        # need an extra ACL for it and a refusal would stop the detector (not verified on Condense).
        if env("KAFKA_IDEMPOTENCE", "false").lower() in ("1", "true", "yes", "on"):
            prod["enable.idempotence"] = True
        self.producer = Producer(prod)
        self.delivery_errors = 0
        self.loop = None

    def describe(self):
        return f"kafka in={self.in_topic} out={self.out_topic} challenge={self.challenge_topic}"

    async def start(self):
        self.loop = asyncio.get_running_loop()
        self.consumer.subscribe([self.in_topic])

    def _cb(self, err, _msg):
        if err:
            self.delivery_errors += 1
            if self.delivery_errors <= 5 or self.delivery_errors % 100 == 0:
                print(f"[kafka] delivery error #{self.delivery_errors}: {err}", flush=True)

    async def fetch(self, max_n=200, timeout=0.5):
        msgs = await self.loop.run_in_executor(None, self.consumer.consume, max_n, timeout)
        out = []
        for m in msgs or []:
            if m.error():
                print(f"[kafka] consumer error: {m.error()}", flush=True)
                continue

            async def _ack(m=m):
                self.consumer.store_offsets(message=m)
            out.append(Incoming(m.value(), _ack))
        return out

    async def publish(self, dest, key, data):
        if dest in self.extra_topics:
            topic = self.extra_topics[dest]
            if not topic:
                return
        else:
            topic = self.challenge_topic if dest == "challenge" else self.out_topic
        while True:
            try:
                self.producer.produce(topic, key=key, value=data, callback=self._cb)
                break
            except BufferError:
                self.producer.poll(0.2)
        self.producer.poll(0)

    async def flush(self, timeout=5.0):
        """Wait for outstanding outputs; returns how many are still undelivered."""
        return await self.loop.run_in_executor(None, self.producer.flush, timeout)

    async def close(self):
        await self.flush()
        self.consumer.close()          # commits only offsets stored after confirmed delivery


# ---------------------------------------------------------------- nats

class NatsTransport:
    def __init__(self):
        self.url = env("NATS_URL", required=True)
        self.stream = env("STREAM_NAME", required=True)
        self.in_subject = env("INPUT_SUBJECT", required=True)        # e.g. shadowcheck.telemetry.>
        self.out_subject = env("OUTPUT_SUBJECT", required=True)      # e.g. shadowcheck.events
        self.challenge_subject = env("CHALLENGE_SUBJECT") or self.out_subject
        self.extra_subjects = {"trusted": env("TRUSTED_SUBJECT"), "quarantine": env("QUARANTINE_SUBJECT")}
        self.consumer_name = env("CONSUMER_NAME", required=True)
        self.nc = self.js = self.sub = None
        self.delivery_errors = 0

    def describe(self):
        return (f"nats {self.url} stream={self.stream} in={self.in_subject} "
                f"out={self.out_subject} challenge={self.challenge_subject}")

    async def start(self):
        import nats
        opts = {"servers": self.url.split(","), "name": env("NATS_CLIENT_NAME", "shadowcheck-detector")}
        mech = env("NATS_AUTH_MECHANISM", "NONE").upper()
        if mech == "TOKEN":
            opts["token"] = env("NATS_TOKEN", required=True)
        elif mech == "USERNAME_PASSWORD":
            opts["user"] = env("NATS_USERNAME", required=True)
            opts["password"] = env("NATS_PASSWORD", required=True)
        elif mech in ("JWT_NKEY_FILE", "CREDS"):
            opts["user_credentials"] = env("NATS_CREDS_FILE", required=True)
        elif mech == "NKEY":
            opts["nkeys_seed_str"] = env("NATS_NKEY", required=True)
        self.nc = await nats.connect(**opts)
        self.js = self.nc.jetstream()
        self.sub = await self.js.pull_subscribe(self.in_subject, durable=self.consumer_name,
                                                stream=self.stream)

    async def fetch(self, max_n=200, timeout=0.5):
        import nats.errors
        try:
            msgs = await self.sub.fetch(batch=max_n, timeout=timeout)
        except nats.errors.TimeoutError:
            return []
        return [Incoming(m.data, m.ack) for m in msgs]

    async def publish(self, dest, key, data):
        if dest in self.extra_subjects:
            subject = self.extra_subjects[dest]
            if not subject:
                return
        else:
            subject = self.challenge_subject if dest == "challenge" else self.out_subject
        try:
            await self.js.publish(subject, data)       # waits for the JetStream ack
        except Exception as exc:                       # noqa: BLE001
            self.delivery_errors += 1
            print(f"[nats] publish failed: {exc}", flush=True)

    async def flush(self, timeout=5.0):
        await self.nc.flush(timeout=timeout)
        return 0

    async def close(self):
        if self.nc:
            await self.nc.drain()


def make_transport():
    kind = env("TRANSPORT", "kafka").lower()
    if kind == "kafka":
        return KafkaTransport()
    if kind == "nats":
        return NatsTransport()
    sys.exit(f"[transport] unknown TRANSPORT={kind} (use kafka or nats)")
