# Giveaway Fraud Detector

![Python](https://img.shields.io/badge/python-3.10-blue)
![Flask](https://img.shields.io/badge/flask-3.1-green)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-orange)
![License](https://img.shields.io/badge/license-MIT-blue)
[![tests](https://github.com/shraddhagreddy/gleam-fraud-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/shraddhagreddy/gleam-fraud-detector/actions/workflows/tests.yml)

A prototype that spots fake or bot entries in online giveaway campaigns (the kind run on platforms like Gleam), and tells people **why** an entry was flagged instead of silently banning it.

## What it does

Each entry is checked for common signs of abuse:

- **Disposable email domains** (from a list of known throwaway providers)
- **Duplicate emails** already seen in the campaign
- **VPN, proxy or hosting IP addresses**, looked up through ipapi.co and cached for a day
- **Bot-like speed:** too many actions per minute

A logistic regression model combines these signals into a fraud probability. Every flag comes with a plain-English reason, and users can **appeal** a flag, which admins review on a separate page.

## Results

Trained on a **synthetic** dataset of 500 entries (about 75% labelled fraud), with an 80/20 split (`random_state=42`):

| Metric | Score |
|---|---|
| Accuracy | 0.89 |
| Precision (fraud) | 0.92 |
| Recall (fraud) | 0.95 |
| ROC AUC | 0.83 |

These numbers come from `python train_model.py` on the data in `data/`. Because the data is generated, they show the pipeline works end to end, not how the model would do on real campaign traffic. The next step would be real (anonymised) entries and a class balance closer to real life, where most entries are genuine.

## How it fits together

```
entry ──► fraud_detector.check_entry()
            ├─ disposable email?   (data/disposable_domains.txt)
            ├─ duplicate email?
            ├─ IP lookup (ipapi.co, cached)
            └─ actions per minute
                    │
                    ▼
          models/fraud_model.pkl  (logistic regression)
                    │
                    ▼
        Flask app: flagged entries, reasons, chart, appeals
```

## Run it locally

```bash
git clone https://github.com/shraddhagreddy/gleam-fraud-detector.git
cd gleam-fraud-detector
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python generate_data.py   # optional: regenerate the synthetic dataset
python train_model.py     # train the model and print its metrics
python app.py             # open http://localhost:5000
pytest                    # run the tests
```

The app creates its SQLite database in `instance/` on first run.

## Project structure

```
gleam-fraud-detector/
├── app.py               # Flask app: login, dashboard, chart data API, appeals
├── fraud_detector.py    # rule checks and IP lookup
├── generate_data.py     # builds the synthetic training data
├── train_model.py       # trains and evaluates the logistic regression model
├── models/fraud_model.pkl
├── data/                # disposable domains, training data, sample entries
├── templates/           # HTML pages (Jinja2)
├── migrations/          # database migrations (Flask-Migrate)
└── tests/               # pytest tests for the detector (offline)
```

## Tech stack

Python, Flask, Flask-Login, SQLAlchemy and SQLite, scikit-learn, pandas, Jinja2. Deployable with gunicorn (see `Procfile` and `.render.yaml`).

## License

MIT
