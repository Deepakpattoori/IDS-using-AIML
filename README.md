# AI-Based Intrusion Detection System (IDS)

## Project Overview
This project implements an AI-based Intrusion Detection System using Machine Learning to detect and classify network attacks such as DoS, Probe, R2L, and U2R.

## Technologies Used
- Python
- Machine Learning (Random Forest)
- NSL-KDD Dataset
- Pandas, NumPy, Scikit-learn

## Project Structure
- train_model.py – Train the ML model
- predict.py – Predict attack type
- dataset/ – NSL-KDD dataset files

## How to Run the Project

1. Clone the repository
2. Install required libraries:
pip install -r requirements.txt
3. Train the model:
python train_model.py

4. Run prediction:
python predict.py

## Output
- SAFE → Normal network traffic
- ALERT → Attack detected (DoS / Probe / R2L / U2R)