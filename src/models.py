"""Train one detector of each kind per log source."""
import numpy as np
import torch
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from torch import nn

SEED = 42
DEFAULT_AE_EPOCHS = 20
DEFAULT_IF_TREES = 200
DEFAULT_RF_TREES = 100
DEFAULT_LR_MAX_ITER = 2000


def resolve_ae_device(device):
    if device == "auto":
        return "cuda" if torch.cuda.is_available() else "cpu"
    if device == "cuda" and not torch.cuda.is_available():
        raise ValueError("CUDA is unavailable in this PyTorch environment")
    return device


class IsolationForestDetector:
    def __init__(self, contamination=0.05, *, n_estimators=DEFAULT_IF_TREES,
                 max_samples="auto", max_features=1.0):
        # The Isolation Forest expects about 5% of lines to be outliers.
        self.model = make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(),
            IsolationForest(n_estimators=n_estimators, contamination=contamination,
                            max_samples=max_samples, max_features=max_features,
                            random_state=SEED, n_jobs=-1))

    def fit(self, X, y=None):
        self.model.fit(X)
        return self

    def predict(self, X):
        return self.model.predict(X) == -1        # -1 = outlier


class SupervisedDetector:
    def __init__(self, kind, *, rf_trees=DEFAULT_RF_TREES, lr_max_iter=DEFAULT_LR_MAX_ITER,
                 C=1.0, class_weight="balanced", max_depth=None,
                 min_samples_leaf=1, max_features="sqrt"):
        if kind == "logreg":
            classifier = LogisticRegression(max_iter=lr_max_iter, class_weight=class_weight, C=C)
        else:
            classifier = RandomForestClassifier(
                n_estimators=rf_trees, random_state=SEED, n_jobs=-1, class_weight=class_weight,
                max_depth=max_depth, min_samples_leaf=min_samples_leaf, max_features=max_features
            )
        self.model = make_pipeline(FunctionTransformer(np.log1p), StandardScaler(), classifier)

    def fit(self, X, y):
        if len(set(y)) < 2:
            self.constant = bool(y[0]) if len(y) else False
            return self
        self.constant = None
        self.model.fit(X, y)
        return self

    def predict(self, X):
        if self.constant is not None:
            return np.full(len(X), self.constant)
        return self.model.predict(X).astype(bool)


class Autoencoder(nn.Module):
    def __init__(self, n, bottleneck=8):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(n, 64), nn.ReLU(),
            nn.Linear(64, 32), nn.ReLU(),
            nn.Linear(32, bottleneck), nn.ReLU(),
            nn.Linear(bottleneck, 32), nn.ReLU(),
            nn.Linear(32, 64), nn.ReLU(),
            nn.Linear(64, n),
        )

    def forward(self, x):
        return self.net(x)


class AutoencoderDetector:
    def __init__(self, epochs=DEFAULT_AE_EPOCHS, batch_size=256, lr=1e-3, percentile=99.0,
                 *, device="auto", bottleneck=8):
        self.epochs = epochs
        self.batch_size = batch_size
        self.lr = lr
        self.percentile = percentile
        self.device = device
        self.bottleneck = bottleneck

    def fit(self, X, y):
        """Uses only the normal lines (y == 0)."""
        device = resolve_ae_device(getattr(self, "device", "auto"))
        torch.manual_seed(SEED)
        normal_lines = X[y == 0]
        order = np.random.default_rng(SEED).permutation(len(normal_lines))
        # Calibrate on normal rows from the training split, away from evaluation data.
        calibration_size = max(len(order) // 10, 1)
        calibration = normal_lines[order[:calibration_size]]
        training = normal_lines[order[calibration_size:]]

        self.scaler = make_pipeline(FunctionTransformer(np.log1p), StandardScaler()).fit(training)
        data = self._tensor(training, device)
        self.model = Autoencoder(data.shape[1], self.bottleneck).to(device)
        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr)
        for _ in range(self.epochs):
            order = torch.randperm(len(data), device=device)
            for i in range(0, len(data), self.batch_size):
                batch = data[order[i:i + self.batch_size]]
                optimizer.zero_grad()
                loss = ((self.model(batch) - batch) ** 2).mean()
                loss.backward()
                optimizer.step()
        self.calibration_errors_ = self.score(calibration)
        self.threshold = np.percentile(self.calibration_errors_, self.percentile)
        return self

    def _tensor(self, X, device):
        return torch.from_numpy(self.scaler.transform(X)).to(device=device, dtype=torch.float32)

    def score(self, X):
        self.model.eval()
        device = next(self.model.parameters()).device
        with torch.no_grad():
            x = self._tensor(X, device)
            errors = [((self.model(batch) - batch) ** 2).mean(dim=1)
                      for batch in x.split(self.batch_size)]
            return torch.cat(errors).cpu().numpy()

    def predict(self, X):
        return self.score(X) > self.threshold


def make_models(*, ae_epochs=DEFAULT_AE_EPOCHS, if_trees=DEFAULT_IF_TREES,
                rf_trees=DEFAULT_RF_TREES, lr_max_iter=DEFAULT_LR_MAX_ITER, ae_device="auto"):
    return {
        "Isolation Forest": lambda: IsolationForestDetector(n_estimators=if_trees),
        "Logistic Regression": lambda: SupervisedDetector("logreg", lr_max_iter=lr_max_iter),
        "Random Forest": lambda: SupervisedDetector("rf", rf_trees=rf_trees),
        "Autoencoder": lambda: AutoencoderDetector(epochs=ae_epochs, device=ae_device),
    }
