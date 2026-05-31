import joblib
import pandas as pd
rf = joblib.load('models/rf_model.pkl')
if_model = joblib.load('models/if_model.pkl')
df = pd.DataFrame([{'processId': 0, 'threadId': 0, 'parentProcessId': 0, 'userId': 0, 'mountNamespace': 0, 'sus_syscalls': 0, 'error_count': 0}])
rf_prob = rf.predict_proba(df)[0][1]
if_score = -if_model.score_samples(df)[0]
final = (0.6 * rf_prob) + (0.4 * if_score)
print(f"rf_prob: {rf_prob}, if_score: {if_score}, final host_score: {final}")
