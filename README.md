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

A logistic regression model combines these signals into a fraud probability, and it is checked against the rules on their own so it has to earn its place. Every flag comes with a plain-English reason, and users can **appeal** a flag, which admins review on a separate page.

## Results

The training data is **synthetic**: 5,000 entries from `generate_data.py` (seed 42), with about **8% fraud**, because in real giveaways most entries are genuine. The two classes overlap on purpose: some fraud looks human, and some genuine people use a VPN or enter twice.

`train_model.py` holds out a stratified 20% test set (1,000 entries, 78 of them fraud). On the other 80% it runs 5-fold cross-validation to choose each method's flagging threshold, so the test set is never used to tune anything. The baseline scores an entry by how many of the four checks it fails.

| On the test set | Average precision | ROC AUC | Precision | Recall | F1 | Entries flagged |
|---|---|---|---|---|---|---|
| Rules only (count of failed checks) | 0.748 | 0.941 | **0.962** | 0.641 | 0.769 | 5.2% |
| Logistic regression | **0.854** | **0.946** | 0.921 | **0.744** | **0.823** | 6.3% |

* Fraud is the minority class, so **average precision** (the area under the precision-recall curve) is the headline metric. A model that never flagged anything would still be 92% accurate here, so accuracy isn't reported.
* The model catches about **one in six more fraudulent entries** than the rules (recall 0.744 vs 0.641), for a small drop in precision. The rules treat every signal as equal; the model learns how much each one matters and how they combine.
* With only 78 fraud cases in the test set, a difference of a few points is within noise. The gap in average precision (0.85 vs 0.75) is larger than that.
* These numbers show the method on data with a known answer, not performance on real campaign traffic. The next step is real, anonymised entries and their review outcomes.

Rerun with `python generate_data.py && python train_model.py`. The script also saves `models/metrics.json`.

### What changed from the first version

The first model was trained on a dataset that was 75% fraud and fed the raw network number (ASN) into the model as if it were a quantity. It now uses a realistic fraud rate, turns the ASN into a yes/no "hosting or VPN network" signal, is compared against the rules, and saves its chosen threshold with the model. The app also used to miss disposable emails stored as `1` rather than `"disposable"`; both now count.

## How it fits together

```
entry ──► fraud_detector.check_entry()
            ├─ disposable email?   (data/disposable_domains.txt)
            ├─ duplicate email?
            ├─ IP lookup (ipapi.co, cached)
            └─ actions per minute
                    │
                    ▼
     features.py → 4 signals → models/fraud_model.pkl
                    (logistic regression + chosen threshold)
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
python generate_data.py   # optional: regenerate the synthetic dataset (seeded)
python train_model.py     # compare rules and model, save the model and metrics.json
python app.py             # open http://localhost:5000
pytest                    # run the tests
```

The app creates its SQLite database in `instance/` on first run, with two demo logins: `admin` / `admin123` and `reviewer` / `review123`.

For a real deployment, set these environment variables:

| Variable | What it does |
|---|---|
| `SECRET_KEY` | Signs login sessions. Without it, a random key is made at start-up, so sessions end when the app restarts. |
| `ADMIN_PASSWORD`, `REVIEWER_PASSWORD` | Replace the demo passwords when the accounts are first created. Passwords are stored only as hashes. |
| `DATABASE_URL` | Use another database instead of the local SQLite file. |

## Project structure

```
gleam-fraud-detector/
├── app.py               # Flask app: login, dashboard, chart data API, appeals
├── fraud_detector.py    # rule checks and IP lookup
├── features.py          # turns an entry into the model's four signals (shared by app and training)
├── generate_data.py     # builds the seeded synthetic training data
├── train_model.py       # cross-validation, threshold choice, rules vs model on a held-out test set
├── models/              # fraud_model.pkl (model, features, threshold) and metrics.json
├── data/                # disposable domains, training data, sample entries
├── templates/           # HTML pages (Jinja2)
├── migrations/          # database migrations (Flask-Migrate)
└── tests/               # pytest: rule checks, features, data generator and training (offline)
```

## Tech stack

Python 3.11, Flask, Flask-Login, SQLAlchemy and SQLite, scikit-learn, pandas, Jinja2. Deployed on Render with gunicorn (see `Procfile` and `.render.yaml`). `.python-version` pins Python 3.11, because the pinned numpy has no ready-made build for newer Python versions. The test workflow installs with that version, starts gunicorn and loads the login page, so a change that would break the deploy fails the tests first.

## License

MIT
