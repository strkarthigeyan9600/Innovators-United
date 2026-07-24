from sklearn.ensemble import IsolationForest
import numpy as np
import pickle
import os

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'iforest_model.pkl')

class ThreatDetector:
    def __init__(self):
        self.model = IsolationForest(
            n_estimators=100, 
            contamination=0.05, 
            random_state=42
        )
        self.is_trained = False
        self._load_or_train_initial()

    def _load_or_train_initial(self):
        """Load model if exists, else train with dummy baseline data."""
        if os.path.exists(MODEL_PATH):
            with open(MODEL_PATH, 'rb') as f:
                self.model = pickle.load(f)
            self.is_trained = True
        else:
            # Train with baseline legitimate traffic characteristics
            # Features: [req_rate, payload_size, error_rate, unique_ips, avg_latency]
            baseline_data = np.array([
                [5, 1200, 0.01, 50, 0.02],
                [10, 1500, 0.02, 60, 0.03],
                [2, 800, 0.00, 30, 0.01],
                [20, 2000, 0.05, 100, 0.05],
                [8, 1100, 0.01, 40, 0.02]
            ])
            self.model.fit(baseline_data)
            self.is_trained = True
            
            # Save for future use
            with open(MODEL_PATH, 'wb') as f:
                pickle.dump(self.model, f)

    def analyze_traffic_vector(self, vector: list) -> bool:
        """
        Returns True if anomalous (threat), False if normal.
        """
        if not self.is_trained:
            return False
            
        data = np.array([vector])
        prediction = self.model.predict(data)
        
        # Isolation Forest returns -1 for outliers, 1 for inliers
        return prediction[0] == -1
