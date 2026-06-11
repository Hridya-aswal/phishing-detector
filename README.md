# 🛡️ PhishGuard — AI Powered Phishing URL Detector

## 📌 Project Overview
PhishGuard is a machine learning web application that detects whether a URL is legitimate or a phishing attempt. Built using Python, scikit-learn, and Flask.

## 🎯 Problem Statement
Phishing attacks are one of the most common cybersecurity threats today. 
This project uses machine learning to automatically identify malicious URLs 
and protect users from phishing attempts.

## 🧠 How It Works
1. User pastes a URL into the web interface
2. The application extracts 87 features from the URL
3. A trained Random Forest model analyses these features
4. The model predicts whether the URL is Safe or Phishing

## 📊 Dataset
- **Source:** Web Page Phishing Detection Dataset (Kaggle)
- **Size:** 11,000+ URLs
- **Features:** 87 URL-based features
- **Labels:** Legitimate (0) or Phishing (1)

## ⚙️ ML Model
- **Algorithm:** Random Forest Classifier
- **Accuracy:** [YOUR ACCURACY]%
- **Key Features Used:** URL length, HTTPS presence, number of dots, 
  suspicious keywords, domain patterns

## 🛠️ Tech Stack
- **Language:** Python
- **ML Library:** Scikit-learn
- **Web Framework:** Flask
- **Data Processing:** Pandas, NumPy
- **Frontend:** HTML, CSS

## 📁 Project Structure
phishing-detector/
│
├── app.py                  # Flask web application
├── templates/
│   └── index.html          # Frontend webpage
├── requirements.txt        # Python dependencies
└── README.md               # Project documentation
## 📈 Results
- Model Accuracy: [YOUR ACCURACY]%
- Successfully detects common phishing patterns including:
  - Suspicious domain names
  - Missing HTTPS
  - IP addresses used as domains
  - Phishing keywords in URL
  - Suspicious TLD extensions

## 🔮 Future Improvements
- Add email text analysis using NLP
- Integrate real-time domain age checking
- Browser extension version
- Add more training data for better accuracy
