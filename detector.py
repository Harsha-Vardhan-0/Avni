import time
import math
from collections import defaultdict

history = defaultdict(list)

def entropy(domain):
    prob = [float(domain.count(c)) / len(domain) for c in dict.fromkeys(domain)]
    return -sum([p * math.log(p) / math.log(2.0) for p in prob])

import time
import math
from collections import defaultdict

history = defaultdict(list)

def entropy(domain):
    prob = [float(domain.count(c)) / len(domain) for c in dict.fromkeys(domain)]
    return -sum([p * math.log(p) / math.log(2.0) for p in prob])

def analyze_dns(domain):

    # 🔹 FILTERS (ADD THIS PART)
    # if "_spotify" in domain or "_googlecast" in domain:
    #     return None

    if domain.endswith(".local."):
        return ["✅ Local traffic"]

    if domain.startswith("_"):
        return ["✅ Service discovery"]

    if "laptop" in domain.lower() or "android" in domain.lower():
        return ["✅ Device hostname"]

    # 🔹 ORIGINAL LOGIC
    alerts = []
    now = time.time()

    if entropy(domain) > 4:
        alerts.append("⚠️ Suspicious (DGA-like)")

    history[domain].append(now)
    history[domain] = [t for t in history[domain] if now - t < 10]

    if len(history[domain]) > 10:
        alerts.append("⚠️ Possible fast-flux")

    return alerts if alerts else ["✅ Normal"]