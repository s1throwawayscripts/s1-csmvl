"""Shared mobile relevance filter for GHSA/OSV-format advisories (OSV schema)."""
import re
MAVEN = ("androidx.", "com.android.", "com.google.android.", "com.google.firebase.", "com.facebook.android.", "com.squareup.okhttp3", "io.reactivex.")
NPM = ("react-native", "@react-native", "@capacitor/", "cordova-", "expo-")
TXT = re.compile(r"\b(android|ios|iphone|ipad|webview|react native|flutter|xamarin|mobile app)\b", re.I)

def is_mobile(doc, eco):
    """eco: OSV ecosystem name (Android, Maven, npm, Pub, SwiftURL)."""
    pk = [a.get("package", {}).get("name", "") for a in doc.get("affected", [])]
    text = doc.get("summary", "") + " " + doc.get("details", "")
    if eco in ("Android", "Pub", "SwiftURL"): return True
    if eco == "Maven": return any(p.startswith(MAVEN) for p in pk) or bool(TXT.search(text))
    if eco == "npm":
        return any(p.startswith(NPM) or p == "expo" for p in pk) or (not doc.get("id", "").startswith("MAL-") and bool(TXT.search(text)))
    return False

def summarize(d):
    return {"id": d["id"], "aliases": d.get("aliases", []), "published": d.get("published"), "modified": d.get("modified"),
            "packages": [a.get("package", {}).get("name", "") for a in d.get("affected", [])],
            "summary": d.get("summary", ""), "details": d.get("details", "")[:1500],
            "severity": d.get("severity", []), "db": d.get("database_specific", {}),
            "affected": [{"pkg": a.get("package"), "ranges": a.get("ranges"), "versions": (a.get("versions") or [])[:10]} for a in d.get("affected", [])],
            "refs": [x["url"] for x in d.get("references", [])][:8]}
