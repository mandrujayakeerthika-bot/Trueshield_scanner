import os
import re
import ipaddress
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

try:
    import fitz  # PyMuPDF
except ImportError:
    fitz = None

try:
    from PIL import Image
    import pytesseract
except ImportError:
    Image = None
    pytesseract = None

try:
    import cv2
    import numpy as np
except ImportError:
    cv2 = None
    np = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024  # 12 MB maximum upload
app.config["UPLOAD_FOLDER"] = os.path.join(os.path.dirname(__file__), "temp_uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "pdf", "txt", "eml", "csv"}
URL_RE = re.compile(r'(?i)\b(?:https?://|www\.)[^\s<>"\'()]+')
SUSPICIOUS_TERMS = {
    "urgent": 12, "immediately": 10, "verify your account": 18,
    "account suspended": 22, "kyc": 12, "password": 8,
    "otp": 8, "click here": 12, "claim your prize": 22,
    "you have won": 18, "update your details": 16,
    "bank account": 8, "upi": 8, "payment failed": 12,
    "limited time": 10, "act now": 12, "send money": 18,
    "gift card": 18, "refund": 8
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
TRUSTED_SUFFIXES = (".gov.in", ".gov", ".edu", ".ac.in")  # not a guarantee of safety


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def extract_urls(text):
    found = []
    for item in URL_RE.findall(text or ""):
        cleaned = item.rstrip(".,;:!?)]}")
        if cleaned.lower().startswith("www."):
            cleaned = "http://" + cleaned
        if cleaned not in found:
            found.append(cleaned)
    return found[:20]



def analyze_url(url):
    """Local URL pattern checks only; this does not query a reputation database."""
    reasons = []
    score = 0
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return {
            "url": url, "risk": 50, "verdict": "UNVERIFIED",
            "reasons": ["The URL could not be parsed reliably."]
        }

    try:
        ipaddress.ip_address(host)
        score += 30
        reasons.append("The link uses a raw IP address instead of a normal domain.")
    except ValueError:
        pass

    if parsed.scheme != "https":
        score += 8
        reasons.append("The link does not use HTTPS. This alone does not prove it is malicious.")

    if host in SHORTENERS:
        score += 25
        reasons.append("The link uses a URL-shortening service, so its final destination is hidden.")

    if len(url) > 120:
        score += 8
        reasons.append("The URL is unusually long.")

    if "@" in parsed.netloc:
        score += 25
        reasons.append("The URL contains an @ symbol in its network location, which can disguise the destination.")

    if host.count("-") >= 2:
        score += 10
        reasons.append("The domain contains several hyphens.")

    if re.search(r'\d{4,}', host):
        score += 10
        reasons.append("The domain contains a long sequence of digits.")

    if host.startswith("xn--") or ".xn--" in host:
        score += 15
        reasons.append("The domain uses internationalized/punycode characters; check the spelling carefully.")

    if any(word in host for word in ("login", "verify", "secure", "update", "wallet", "bank")):
        score += 8
        reasons.append("The domain contains words often used in account-verification lures.")

    if parsed.port not in (None, 80, 443):
        score += 8
        reasons.append("The URL uses a non-standard web port.")

    if host.endswith(TRUSTED_SUFFIXES):
        reasons.append("The domain uses a government or education-style suffix; this alone does not prove it is safe.")

    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 20 else "NO OBVIOUS WARNING SIGNS"
    if not reasons:
        reasons.append("No obvious URL pattern warning signs were found. No live reputation lookup was performed.")

    return {
        "url": url,
        "risk": score,
        "verdict": verdict,
        "reasons": reasons,
        "verification": "PATTERN CHECK ONLY — URL reputation was not checked online."
    }


def analyze_text(text, source="TEXT"):
    """Explainable heuristic screening. It is not an AI model or a threat-intelligence verdict."""
    content = (text or "").strip()
    if not content:
        return {
            "verdict": "UNVERIFIED", "risk": 0,
            "reasons": ["No readable text was provided."],
            "urls": [], "source": source
        }

    lower = re.sub(r"\s+", " ", content.lower())
    score = 0
    reasons = []

    # Low-weight context indicators: a word such as "KYC" alone is not proof of fraud.
    context_terms = {
        "urgent": 5, "immediately": 5, "kyc": 5, "otp": 5,
        "password": 5, "bank account": 4, "upi": 4,
        "limited time": 5, "act now": 5
    }
    for phrase, points in context_terms.items():
        if phrase in lower:
            score += points
            reasons.append(f"Contains the term '{phrase}', which needs context.")

    # Stronger combinations that resemble common phishing/social-engineering patterns.
    account_suspension = bool(re.search(
        r"\b(?:kyc|account|bank account|wallet)\b.{0,55}\b(?:suspend(?:ed)?|block(?:ed)?|deactivat(?:ed|ion)|hold)\b"
        r"|\b(?:suspend(?:ed)?|block(?:ed)?|deactivat(?:ed|ion)|hold)\b.{0,55}\b(?:kyc|account|bank account|wallet)\b",
        lower
    ))
    if account_suspension:
        score += 28
        reasons.append("Claims that an account, wallet or KYC service is suspended/blocked.")

    asks_for_secret = bool(
        re.search(r"\b(?:otp|one[- ]time password|password|pin|upi pin|cvv)\b", lower)
        and re.search(r"\b(?:share|send|tell|provide|reply|enter|confirm|submit)\b", lower)
    )
    if asks_for_secret:
        score += 35
        reasons.append("Appears to request sensitive credentials such as an OTP, password, PIN or CVV.")

    requests_account_action = bool(re.search(
        r"\b(?:verify|update|reactivate|restore|confirm|validate)\b.{0,45}\b(?:account|kyc|bank|wallet|card|details)\b"
        r"|\b(?:account|kyc|bank|wallet|card|details)\b.{0,45}\b(?:verify|update|reactivate|restore|confirm|validate)\b",
        lower
    ))
    if requests_account_action:
        score += 14
        reasons.append("Requests an account or identity-detail update.")

    urls_found = extract_urls(content)
    urges_click = bool(re.search(r"\b(?:click|tap|open|visit|follow)\b", lower))
    if urls_found and urges_click:
        score += 22
        reasons.append("Encourages the recipient to open a link included in the message.")

    if urls_found and account_suspension:
        score += 15
        reasons.append("Combines an account-suspension claim with a link.")

    if urls_found and requests_account_action:
        score += 12
        reasons.append("Combines an account-update request with a link.")

    if re.search(r"\b(?:free money|double your money|guaranteed profit|claim your prize|you have won)\b", lower):
        score += 22
        reasons.append("Promises a prize or unusually attractive financial reward.")

    if re.search(r"\b(?:send money|transfer money|pay now|payment urgently)\b", lower):
        score += 12
        reasons.append("Pressures the recipient to make a payment or transfer.")

    score = min(score, 100)
    urls = [analyze_url(u) for u in urls_found]

    if urls:
        max_url = max(item["risk"] for item in urls)
        if max_url >= 50:
            score = max(score, max_url)
            reasons.append("At least one URL has multiple suspicious technical patterns.")
        elif max_url >= 20:
            score = max(score, max_url)
            reasons.append("At least one URL has suspicious technical patterns.")

    # This scanner cannot prove that a message is malicious. Use risk labels, not a claim of certainty.
    if score >= 65:
        verdict = "HIGH RISK"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "NO OBVIOUS WARNING SIGNS"

    if not reasons:
        reasons.append("No obvious warning patterns were found in the supplied text.")

    return {
        "verdict": verdict,
        "risk": score,
        "reasons": reasons,
        "urls": urls,
        "source": source,
        "note": (
            "Heuristic screening only. This version does not use live threat-intelligence lookups. "
            "No warning signs found does not mean the content is guaranteed safe."
        )
    }

def extract_image_text(path):
    if Image is None or pytesseract is None:
        raise RuntimeError("Image OCR dependencies are missing. Install Pillow and pytesseract, and install Tesseract OCR on your computer.")
    return pytesseract.image_to_string(Image.open(path))


def extract_pdf_text(path):
    if fitz is None:
        raise RuntimeError("PDF support is missing. Install PyMuPDF.")
    doc = fitz.open(path)
    text = "\n".join(page.get_text() for page in doc)
    doc.close()
    if not text.strip():
        raise RuntimeError("This PDF has no selectable text. Scanned PDFs need OCR support; try uploading page images.")
    return text


def decode_qr(path):
    if cv2 is None or np is None:
        return []
    image = cv2.imread(path)
    if image is None:
        return []
    detector = cv2.QRCodeDetector()
    decoded, points, _ = detector.detectAndDecode(image)
    return [decoded] if decoded else []


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan-text", methods=["POST"])
def scan_text():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    source = data.get("source", "TEXT")
    if not isinstance(text, str) or len(text) > 20000:
        return jsonify({"error": "Please enter text under 20,000 characters."}), 400
    return jsonify(analyze_text(text, source))


@app.route("/api/scan-file", methods=["POST"])
def scan_file():
    if "file" not in request.files:
        return jsonify({"error": "Choose a file first."}), 400
    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Choose a file first."}), 400
    if not allowed_file(file.filename):
        return jsonify({"error": "Unsupported file type. Upload JPG, PNG, WEBP, PDF, TXT, EML or CSV."}), 400

    safe_name = secure_filename(file.filename)
    path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
    # Avoid collisions between simultaneous uploads.
    import uuid
    path = os.path.join(app.config["UPLOAD_FOLDER"], uuid.uuid4().hex + "_" + safe_name)
    try:
        file.save(path)
        ext = safe_name.rsplit(".", 1)[1].lower()
        extracted = ""
        qr_values = []
        if ext == "pdf":
            extracted = extract_pdf_text(path)
        elif ext in {"png", "jpg", "jpeg", "webp"}:
            if ext != "webp":
                qr_values = decode_qr(path)
            extracted = extract_image_text(path)
            if qr_values:
                extracted += "\n" + "\n".join(qr_values)
        else:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                extracted = f.read(20000)

        result = analyze_text(extracted, source=ext.upper())
        if qr_values:
            result["qr_codes_found"] = qr_values
            result["reasons"].append("QR content was decoded and included in the scan.")
        result["filename"] = safe_name
        result["extracted_preview"] = extracted[:1200]
        result["note"] = "Heuristic screening only; no live threat-intelligence lookup or antivirus scan was performed. No warning signs found does not guarantee safety."
        return jsonify(result)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "File is too large. Maximum upload size is 12 MB."}), 413


if __name__ == "__main__":
    # Local development only. Public deployment should use the included Procfile/Gunicorn.
    app.run(host="127.0.0.1", port=5000, debug=False)
