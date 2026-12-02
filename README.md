# Secure File Management System

A beginner-friendly Operating Systems + Cybersecurity project built with Python, Flask and SQLite.

## Features
- Account registration and password hashing
- Optional authenticator-app 2FA (TOTP)
- File encryption at rest using Fernet (AES-based authenticated encryption)
- Owner-only deletion and owner-controlled read-only sharing
- File type allowlist and 10 MB upload limit
- Per-user audit log for login, upload, download, share, delete and blocked uploads
- Responsive dashboard

## Run on macOS

1. Install Python 3 if needed.
2. Open Terminal and enter this project folder.
3. Create a virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

4. Install packages:

   ```bash
   pip install -r requirements.txt
   ```

5. Start the app:

   ```bash
   python app.py
   ```

6. Open http://127.0.0.1:5000 in your browser.
7. Register an account, upload a test file, and enable 2FA from the dashboard.

## Demo checklist
1. Register two users in separate browser sessions.
2. Upload a small PDF or TXT file as User A.
3. Share it with User B using User B's username.
4. Log in as User B and confirm the file can be downloaded.
5. Confirm User B cannot delete the file.
6. Enable 2FA for User A, log out, and log in again using the authenticator code.
7. Open Activity to show the audit trail.

## Important security notes
- This is an educational prototype, not a production cloud storage service.
- Keep `encryption.key` private and back it up securely. If it is lost, encrypted files cannot be recovered. Do not upload it to GitHub.
- Set a strong random `FLASK_SECRET_KEY` before any deployment. The included fallback is for local development only.
- Run behind HTTPS and add CSRF protection, rate limiting, secure cookie settings, malware scanning, backups and security testing before real-world use.
- The upload checks are basic validation, not antivirus. This project does not claim to detect malware or prove that buffer-overflow vulnerabilities are absent.
- The built-in Flask development server and `debug=True` are for local learning only. Never expose this setup to the public internet.
