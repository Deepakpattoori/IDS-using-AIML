import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from imblearn.over_sampling import SMOTE
import joblib

# Column names
column_names = [
'duration','protocol_type','service','flag','src_bytes','dst_bytes','land',
'wrong_fragment','urgent','hot','num_failed_logins','logged_in',
'num_compromised','root_shell','su_attempted','num_root','num_file_creations',
'num_shells','num_access_files','num_outbound_cmds','is_host_login',
'is_guest_login','count','srv_count','serror_rate','srv_serror_rate',
'rerror_rate','srv_rerror_rate','same_srv_rate','diff_srv_rate',
'srv_diff_host_rate','dst_host_count','dst_host_srv_count',
'dst_host_same_srv_rate','dst_host_diff_srv_rate',
'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate',
'dst_host_serror_rate','dst_host_srv_serror_rate',
'dst_host_rerror_rate','dst_host_srv_rerror_rate','label','difficulty'
]

# Load dataset
train_df = pd.read_csv("dataset/KDDTrain+.txt", names=column_names)
test_df  = pd.read_csv("dataset/KDDTest+.txt", names=column_names)

# Attack mapping
def map_attack(label):
    if label == 'normal':
        return 'Normal'
    elif label in ['neptune','smurf','back','teardrop']:
        return 'DoS'
    elif label in ['satan','ipsweep','portsweep','nmap']:
        return 'Probe'
    elif label in ['guess_passwd','ftp_write','imap','phf','multihop']:
        return 'R2L'
    else:
        return 'U2R'

train_df['attack'] = train_df['label'].apply(map_attack)
test_df['attack']  = test_df['label'].apply(map_attack)

# Encode categorical features
for col in ['protocol_type','service','flag']:
    le = LabelEncoder()
    train_df[col] = le.fit_transform(train_df[col])
    test_df[col]  = le.transform(test_df[col])

X_train = train_df.drop(['label','difficulty','attack'], axis=1)
y_train = train_df['attack']
X_test  = test_df.drop(['label','difficulty','attack'], axis=1)
y_test  = test_df['attack']

# Handle imbalance
smote = SMOTE()
X_train, y_train = smote.fit_resample(X_train, y_train)

# Train model
model = RandomForestClassifier(n_estimators=100)
model.fit(X_train, y_train)

# Evaluate
y_pred = model.predict(X_test)
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

# Save model
joblib.dump(model, "ids_model.pkl")
print("\nModel saved as ids_model.pkl")
