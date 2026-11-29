from ml.model import train_model
if __name__=="__main__":
    _,metrics=train_model()
    print(f"Synthetic model trained. Accuracy={metrics['accuracy']:.3f}, F1={metrics['f1_weighted']:.3f}")
