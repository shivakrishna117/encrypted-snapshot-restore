"""Realistic guest functions for the workload experiments, hosted by guest_agent.py (`python3 agent.py 0 <fn>`).

Each function initializes before the snapshot (imports, model training: what snapshot-based platforms
such as Lambda SnapStart capture) and then serves `run <small|large>`. Inputs are synthesized in the guest
from a fixed seed, so every clone sees the same request bytes; small and large inputs touch different
memory, which is what the working-set drift experiment needs.

  json   API handler: parse a JSON request body (50 / 20,000 records), validate, aggregate, serialize
  image  thumbnailer: decode-equivalent raster (640x480 / 3000x2000), resize to 256 px, sharpen, JPEG-encode
  ml     inference: random forest (100 trees, trained at init) scores a batch of 1 / 2,000 rows
"""
import hashlib
import io
import json
import random


class JsonFn:
    SIZES = {"small": 50, "large": 20000}

    def run(self, variant):
        rnd = random.Random(42)  # fixed request content, independent of the reseeded global RNG
        body = json.dumps({"orders": [
            {"id": i, "customer": f"c{rnd.randrange(500)}", "category": rnd.choice("ABCDEFGH"),
             "items": [{"sku": rnd.randrange(10000), "qty": rnd.randrange(1, 5), "price": round(rnd.random() * 100, 2)}
                       for _ in range(rnd.randrange(1, 6))]}
            for i in range(self.SIZES[variant])]})
        req = json.loads(body)
        totals = {}
        for o in req["orders"]:
            if not o["items"]:
                raise ValueError("empty order")
            amount = sum(it["qty"] * it["price"] for it in o["items"])
            t = totals.setdefault(o["category"], {"orders": 0, "amount": 0.0})
            t["orders"] += 1
            t["amount"] = round(t["amount"] + amount, 2)
        out = json.dumps({"by_category": dict(sorted(totals.items()))}).encode()
        return hashlib.sha256(out).hexdigest()[:16]


class ImageFn:
    SIZES = {"small": (640, 480), "large": (3000, 2000)}

    def __init__(self):
        from PIL import Image, ImageFilter
        self.Image, self.ImageFilter = Image, ImageFilter
        Image.init()  # load codec plugins at init, as a warmed-up runtime would

    def run(self, variant):
        Image = self.Image
        w, h = self.SIZES[variant]
        noise = Image.effect_noise((w, h), 40)
        grad = Image.linear_gradient("L").resize((w, h))
        img = Image.merge("RGB", (noise, grad, Image.blend(noise, grad, 0.5)))
        img.thumbnail((256, 256))
        img = img.filter(self.ImageFilter.SHARPEN)
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=85)
        return hashlib.sha256(buf.getvalue()).hexdigest()[:16]


class MlFn:
    SIZES = {"small": 1, "large": 2000}

    def __init__(self):
        import numpy as np
        from sklearn.datasets import make_classification
        from sklearn.ensemble import RandomForestClassifier
        self.np = np
        x, y = make_classification(n_samples=5000, n_features=20, n_informative=10, random_state=0)
        self.model = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=0, n_jobs=1).fit(x, y)
        self.queries = np.random.default_rng(1).normal(size=(max(self.SIZES.values()), 20))

    def run(self, variant):
        p = self.model.predict_proba(self.queries[:self.SIZES[variant]])
        return hashlib.sha256(self.np.round(p, 6).tobytes()).hexdigest()[:16]


FUNCTIONS = {"json": JsonFn, "image": ImageFn, "ml": MlFn}
