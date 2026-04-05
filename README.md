# ⚡ NexGuard — AI-Powered Security Ecosystem

A multi-functional Cybersecurity Awareness and Tooling Platform built with Python/Flask.

---

## 🚀 Quick Start (3 steps)

### 1. Install dependencies
```bash
pip install flask opencv-python numpy
```

### 2. Run the server
```bash
python app.py
```

### 3. Open the dashboard
```
http://127.0.0.1:5000
```

---

## 📁 Project Structure

```
NexGuard/
├── app.py              ← Main Flask server & all security logic
├── database.db         ← Auto-created SQLite database (scores)
├── requirements.txt    ← Python dependencies
├── README.md
└── templates/
    └── index.html      ← Complete dashboard UI
```

---

## 🔧 Features

| Module | Description |
|--------|-------------|
| ⚡ AI Phishing Simulator | Generates realistic phishing emails with awareness insights |
| 🔗 Link Analyzer | Heuristic URL threat analysis |
| 🔑 Password Auditor | Entropy analysis + time-to-crack estimation |
| 📷 QR Scanner | Extracts & analyzes URLs from QR codes (Quishing protection) |
| 💀 Breach Checker | Simulated dark web credential leak checker |
| 🔐 Encryption Lab | Caesar, Substitution, and Transposition ciphers |

---

## ⚙️ Notes

- The QR scanner requires `opencv-python`. If it fails, install with: `pip install opencv-python`
- The database (`database.db`) is created automatically on first run
- All features are for **educational purposes only**
