# TrueShield – Digital Safety Scanner

A Flask website for screening pasted SMS/email/link text and uploaded image, PDF, text, EML and CSV files.

## What works

- SMS, email and URL text scanning
- Upload and extract text from PNG/JPG/JPEG/WEBP images using Tesseract OCR
- Extract selectable text from PDFs using PyMuPDF
- Decode QR codes from supported image files using OpenCV
- Scan extracted text and any detected URLs using transparent heuristic rules
- Temporary uploads are deleted after processing; 12 MB upload limit

## Important limitation

This version uses explainable heuristic pattern checks. It is **not** a trained AI model, antivirus engine, live threat-intelligence service, or guarantee of safety. It can miss new scams and can flag legitimate messages. "NO OBVIOUS WARNING SIGNS" never means guaranteed safe. Never enter passwords, OTPs, card details or UPI PINs after following an unsolicited message. Verify with the organisation through its official app or a phone number you already trust.

The app does not open or visit submitted URLs. URL checks are based on visible URL patterns only; no live reputation lookup is performed.

## 1. Install Python

Install Python 3.10 or newer. During Windows installation, select **Add Python to PATH**.

## 2. Open this project folder in VS Code

Open Terminal in the project folder and run:

### Windows
```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## 3. Install Tesseract OCR (required for image OCR)

Install the Tesseract OCR application separately:
- Windows: install the Tesseract OCR package and make sure `tesseract.exe` is on PATH.
- macOS: `brew install tesseract`
- Ubuntu/Debian: `sudo apt install tesseract-ocr`

If Windows cannot find Tesseract, set its path in `app.py` after importing pytesseract:
```python
pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
```
Adjust the path if you installed it elsewhere.

## 4. Run the website

```bash
python app.py
```

Open this address in your browser:
`http://127.0.0.1:5000`

Keep the terminal open while using the website.

## 5. Test examples

Try a clearly suspicious sample such as:
`URGENT: Your bank KYC is suspended. Click this link immediately to update your account: http://example.invalid/verify`

Try a normal sample such as:
`Hi, our study group meeting is at 4 PM in the library.`

These are test examples only. The scanner is heuristic and should not be treated as definitive.

## Public deployment

To let other people on the internet use it, push this folder to a private or public GitHub repository and deploy it to a trusted Python hosting provider that supports Flask. The included `Procfile` starts Gunicorn (`web: gunicorn app:app`). Do not use Flask's development server or `debug=True` in production. Configure HTTPS, request limits, rate limiting, logging without storing private message contents, malware scanning/isolation, and a privacy notice. Consider a separate worker/container for untrusted document parsing. Do not expose API secrets in frontend JavaScript.

The included server binds to `127.0.0.1`, so it is local-only by default. A public website requires deployment and production security configuration.
