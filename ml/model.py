"""Random Forest training, evaluation, prediction, and persistence."""
import json
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score,precision_recall_fscore_support,confusion_matrix,classification_report
from sklearn.model_selection import train_test_split
from ml.generate_demo_data import generate_dataset
from utils.config import CATEGORY_NAMES,MODEL_PATH,MODEL_INFO_PATH

FEATURES=["number_of_alerts","failed_login_count","unique_source_ips","unique_usernames","unique_destination_ports","average_severity","time_window","alert_category_counts"]

def train_model(model_path=MODEL_PATH, info_path=MODEL_INFO_PATH, samples_per_category=100, seed=42):
    data=generate_dataset(samples_per_category,seed); X=data[FEATURES]; y=data["category"]
    X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=.25,random_state=seed,stratify=y)
    model=RandomForestClassifier(n_estimators=120,max_depth=10,random_state=seed,class_weight="balanced")
    model.fit(X_train,y_train); pred=model.predict(X_test)
    precision,recall,f1,_=precision_recall_fscore_support(y_test,pred,average="weighted",zero_division=0)
    labels=[str(x) for x in model.classes_]
    metrics={"accuracy":float(accuracy_score(y_test,pred)),"precision_weighted":float(precision),"recall_weighted":float(recall),"f1_weighted":float(f1),"confusion_matrix":confusion_matrix(y_test,pred,labels=labels).tolist(),"labels":labels,"report":classification_report(y_test,pred,zero_division=0,output_dict=True),"test_samples":len(y_test),"training_samples":len(y_train),"seed":seed,"synthetic_data":True,"description":"Evaluation uses generated synthetic summaries; it does not measure real-world detection accuracy."}
    model_path=Path(model_path); info_path=Path(info_path); model_path.parent.mkdir(parents=True,exist_ok=True); info_path.parent.mkdir(parents=True,exist_ok=True)
    joblib.dump({"model":model,"features":FEATURES,"synthetic_data":True},model_path)
    info_path.write_text(json.dumps(metrics,indent=2),encoding="utf-8")
    return model,metrics

def load_model(model_path=MODEL_PATH):
    path=Path(model_path)
    if not path.exists(): return None
    try: return joblib.load(path)
    except Exception: return None

def predict_incident(features, model_path=MODEL_PATH):
    bundle=load_model(model_path)
    if not bundle: return None,None
    row={name:features.get(name,0) for name in bundle["features"]}
    import pandas as pd
    probs=bundle["model"].predict_proba(pd.DataFrame([row],columns=bundle["features"]))[0]; index=int(np.argmax(probs))
    return str(bundle["model"].classes_[index]),float(probs[index])
