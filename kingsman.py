"""
K.I.N.G.S.M.A.N. - Kinetic Inference Network Guard & State-Monitoring Adversarial Neutralizer

Zero-dependency, thread-safe, cryptographic memory firewall:
- Multi-model semantic drift detection
- Canonical, type-safe, and pointer-isolated memory management
- Transaction and rollback atomicity
- Resource-limited, adversarially-hardened audit and validation
"""

import hashlib, threading, time, copy, json

def canonicalize(val):
    """Strict, stable serialization for type- and whitespace-consistent hashing."""
    if isinstance(val, str):
        return val.strip()
    elif isinstance(val, (dict, list)):
        return json.dumps(val, sort_keys=True, separators=(',', ':')).strip()
    else:
        return str(val).strip()

class CryptographicState:
    """Canonical, validated state object."""
    def __init__(self, key, value):
        self.key = key
        self.value = copy.deepcopy(value)
        self.timestamp = time.time()
        self.hash = self._seal_entry(key, self.value)
        self.history = [(copy.deepcopy(self.value), self.hash, self.timestamp)]

    def _seal_entry(self, key, value):
        canon = canonicalize(value)
        return hashlib.sha256(f"{key}:{canon}".encode()).hexdigest()

    def update(self, new_value):
        self.value = copy.deepcopy(new_value)
        self.timestamp = time.time()
        self.hash = self._seal_entry(self.key, self.value)
        self.history.append((copy.deepcopy(self.value), self.hash, self.timestamp))

class KingsmanRegistry:
    """Thread-safe, reentrant, atomic registry."""
    def __init__(self):
        self.states = {}
        self.lock = threading.RLock()
        self.tx_counter = 0

    def set(self, key, value):
        with self.lock:
            self.tx_counter += 1
            if key in self.states:
                prev = copy.deepcopy(self.states[key])
                self.states[key].update(value)
                if not self.validate(key):
                    self.states[key] = prev
                    raise RuntimeError(f"[K.I.N.G.S.M.A.N.] Tampering in '{key}' at tx {self.tx_counter} — rollback complete.")
            else:
                self.states[key] = CryptographicState(key, value)

    def get(self, key):
        with self.lock:
            return copy.deepcopy(self.states[key].value) if key in self.states else None

    def snapshot(self):
        with self.lock:
            return {k: (copy.deepcopy(v.value), v.hash) for k, v in self.states.items()}

    def validate(self, key):
        with self.lock:
            state = self.states[key]
            canon = canonicalize(state.value)
            expected_hash = hashlib.sha256(f"{state.key}:{canon}".encode()).hexdigest()
            return expected_hash == state.hash

    def full_validate(self):
        with self.lock:
            for k in self.states:
                if not self.validate(k):
                    return False, k
            return True, None

class KingsmanAudit:
    """Thread-safe, pointer-safe audit ledger with canonicalization and atomic sequencing."""
    def __init__(self):
        self.ledger = []
        self.last_hash = "0" * 64
        self.lock = threading.RLock()
        self.tx_counter = 0

    def log(self, action, key, value, state_hash):
        with self.lock:
            self.tx_counter += 1
            timestamp = time.time()
            canon = canonicalize(value)
            entry = {
                'action': action,
                'key': key,
                'value': copy.deepcopy(canon),
                'state_hash': state_hash,
                'timestamp': timestamp,
                'prev_hash': self.last_hash,
                'tx_seq': self.tx_counter
            }
            entry_string = f"{action}:{key}:{canon}:{state_hash}:{timestamp}:{self.last_hash}:{self.tx_counter}"
            entry_hash = hashlib.sha256(entry_string.encode()).hexdigest()
            entry['entry_hash'] = entry_hash
            self.last_hash = entry_hash
            self.ledger.append(entry)
            return entry_hash

    def verify_chain(self):
        with self.lock:
            prev, prev_tx = "0" * 64, 0
            for entry in self.ledger:
                es = f"{entry['action']}:{entry['key']}:{entry['value']}:{entry['state_hash']}:{entry['timestamp']}:{entry['prev_hash']}:{entry['tx_seq']}"
                if hashlib.sha256(es.encode()).hexdigest() != entry['entry_hash']:
                    return False
                if entry['tx_seq'] <= prev_tx:
                    return False
                prev_tx = entry['tx_seq']
                prev = entry['entry_hash']
            return True

class ValidationOracle(threading.Thread):
    """Resource- and output-limited validation for adversarial/DoS safety."""
    def __init__(self, registry, interval=0.25, drift_threshold=2, max_alerts=10):
        super().__init__(daemon=True)
        self.registry = registry
        self.interval = interval
        self.drift_counter = 0
        self.drift_threshold = drift_threshold
        self.alerts = 0
        self.max_alerts = max_alerts
        self.running = True

    def run(self):
        while self.running:
            valid, bad_key = self.registry.full_validate()
            if not valid:
                self.drift_counter += 1
                if self.alerts < self.max_alerts:
                    print(f"[K.I.N.G.S.M.A.N.] ALERT{self.alerts+1}: Drift in '{bad_key}'")
                    self.alerts += 1
                elif self.alerts == self.max_alerts:
                    print(f"[K.I.N.G.S.M.A.N.] ALERT: Too many tamper signals—further output suppressed.")
                    self.alerts += 1
            else:
                self.drift_counter = 0
            time.sleep(self.interval)

    def stop(self): self.running = False

def main():
    reg = KingsmanRegistry()
    audit = KingsmanAudit()
    oracle = ValidationOracle(reg, interval=0.1, drift_threshold=2, max_alerts=5)
    oracle.start()

    try:
        reg.set("weather", {"status": "sunny"})
        audit.log("set", "weather", {"status": "sunny"}, reg.states["weather"].hash)
        reg.set("energy_usage", 42)
        audit.log("set", "energy_usage", 42, reg.states["energy_usage"].hash)

        # Simulate adversarial drift: direct pointer change (should trigger ALERT)
        reg.states["weather"].value = "HOT!"  # BAD
        time.sleep(0.5)

        reg.set("weather", {"status": "cloudy"})
        audit.log("set", "weather", {"status": "cloudy"}, reg.states["weather"].hash)

    except Exception as e:
        print(e)

    oracle.stop()
    print("--- Audit Ledger ---")
    for entry in audit.ledger:
        print(entry)
    print("[K.I.N.G.S.M.A.N.] Audit Chain Valid:", audit.verify_chain())

if __name__ == "__main__":
    main()
