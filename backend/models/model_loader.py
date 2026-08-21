"""ML Model Loader — loads DoS (Random Forest) and Rootkit (XGBoost) models.

Loads the two trained classifiers, exposes robust prediction helpers, and
surfaces model metadata (datasets, feature counts, accuracy) for the
dashboard's Model Performance panel.
"""
import pickle, json, os, logging, warnings
import numpy as np

logger = logging.getLogger("model_loader")

# The shipped models are pre-trained pickles. If the locally installed
# scikit-learn version differs from the training version, sklearn emits an
# InconsistentVersionWarning. The models have been validated to predict
# correctly across versions, so we silence only this specific, benign warning
# to keep the console clean at runtime.
try:
    from sklearn.exceptions import InconsistentVersionWarning
    warnings.filterwarnings("ignore", category=InconsistentVersionWarning)
except Exception:
    pass

# scikit-learn 1.8/1.9 can spam this compatibility warning when running
# predictions from older pickled ensemble models. It is noisy during live
# packet floods and does not change the prediction result.
warnings.filterwarnings(
    "ignore",
    message=r".*sklearn\.utils\.parallel\.delayed.*sklearn\.utils\.parallel\.Parallel.*",
    category=UserWarning,
)

# The shipped rootkit XGBoost model is a legacy pickle. XGBoost warns about
# preferring save_model() for future portability; loading is still expected for
# this packaged runtime.
warnings.filterwarnings(
    "ignore",
    message=r".*If you are loading a serialized model.*",
    category=UserWarning,
)

_BASE = os.path.join(os.path.dirname(__file__), '..', '..', 'models')


class ModelLoader:
    def __init__(self):
        self._dos_model = None
        self._rootkit_model = None
        self._dos_features = []
        self._rootkit_n_features = 9
        self._dos_labels = {0: 'BENIGN', 1: 'DoS Attack'}
        self._rootkit_labels = {0: 'BENIGN', 1: 'Rootkit'}
        self._loaded = {'dos': False, 'rootkit': False}
        self._meta = {}
        self._cfg = {}

    # ── loading ──────────────────────────────────────────────────────────
    def load_all(self):
        self._load_config()
        self._load_dos()
        self._load_rootkit()
        return dict(self._loaded)

    def _load_config(self):
        try:
            with open(os.path.join(_BASE, 'engine_config.json')) as f:
                self._cfg = json.load(f)
            self._meta = self._cfg.get('model_meta', {})
        except Exception as e:
            logger.error("Config load failed: %s", e)
            self._cfg, self._meta = {}, {}

    def _load_dos(self):
        path = os.path.join(_BASE, self._cfg.get('dos_model_path', 'dos_rf_model.pkl'))
        try:
            with open(path, 'rb') as f:
                self._dos_model = pickle.load(f)
            self._force_single_threaded(self._dos_model)
            self._dos_features = self._cfg.get('dos_features', [])
            # Trust the model's own feature count if the config disagrees.
            n = getattr(self._dos_model, 'n_features_in_', len(self._dos_features))
            if n and n != len(self._dos_features):
                logger.warning("DoS feature count mismatch (model=%d, config=%d) — using model count", n, len(self._dos_features))
            self._loaded['dos'] = True
            logger.info("DoS RF model loaded — %d features", self.dos_n_features)
        except Exception as e:
            logger.error("DoS model load failed: %s", e)

    @staticmethod
    def _force_single_threaded(model):
        """Pin n_jobs=1 on a loaded estimator.

        These models are pickled with whatever n_jobs the training run used
        (often -1 / "all cores"). For live single-row inference that setting
        is pure overhead: every predict()/predict_proba() call spins up a
        fresh joblib worker pool to parallelise across trees just to predict
        one packet's flow, which competes with the capture and Qt UI threads
        for CPU and was the dominant cause of the freeze during a flood (many
        predictions/sec, each paying full pool spin-up cost).
        """
        try:
            if hasattr(model, 'n_jobs'):
                model.n_jobs = 1
        except Exception:
            pass

    def _load_rootkit(self):
        path = os.path.join(_BASE, self._cfg.get('rootkit_model_path', 'rootkit_xgb_model.pkl'))
        try:
            with open(path, 'rb') as f:
                self._rootkit_model = pickle.load(f)
            self._force_single_threaded(self._rootkit_model)
            self._rootkit_n_features = int(getattr(self._rootkit_model, 'n_features_in_', 9))
            # The extractor (rootkit_features.FEATURE_COLUMNS) and this model
            # must agree on feature count/order — if a future retrained model
            # pickle ever has a different shape, predict_rootkit() would
            # silently fall into its except branch on every call and permanently
            # disable ML-based rootkit scoring with nothing but an easy-to-miss
            # per-call warning. Surface the mismatch loudly at load time instead.
            try:
                from backend.feature_extraction.rootkit_features import FEATURE_COLUMNS
                if self._rootkit_n_features != len(FEATURE_COLUMNS):
                    logger.error(
                        "Rootkit feature count mismatch: model expects %d, extractor produces %d "
                        "(FEATURE_COLUMNS) — ML rootkit scoring will fail on every prediction",
                        self._rootkit_n_features, len(FEATURE_COLUMNS))
            except ImportError:
                pass
            self._loaded['rootkit'] = True
            logger.info("Rootkit XGBoost model loaded — %d features", self._rootkit_n_features)
        except Exception as e:
            logger.error("Rootkit model load failed: %s", e)

    # ── prediction ───────────────────────────────────────────────────────
    @staticmethod
    def _confidence(model, proba: np.ndarray, pred) -> float:
        """Robustly map a prediction to the probability of its own class.

        Indexing proba by the raw class label only works when classes are
        0..n-1; here we look up the position of the predicted label inside
        ``model.classes_`` so it stays correct for any label encoding.
        """
        try:
            classes = list(getattr(model, 'classes_', []))
            idx = classes.index(pred) if pred in classes else int(np.argmax(proba))
            return float(proba[idx]) * 100.0
        except Exception:
            return float(np.max(proba)) * 100.0

    def predict_dos(self, feature_vector: np.ndarray):
        """Return (label, confidence%)."""
        if not self._loaded['dos'] or self._dos_model is None:
            return None, 0.0
        try:
            x = np.asarray(feature_vector, dtype=np.float32).reshape(1, -1)
            pred = self._dos_model.predict(x)[0]
            proba = self._dos_model.predict_proba(x)[0]
            conf = self._confidence(self._dos_model, proba, pred)
            return self._dos_labels.get(int(pred), 'Unknown'), conf
        except Exception as e:
            logger.warning("DoS prediction error: %s", e)
            return None, 0.0

    def predict_rootkit(self, feature_vector: np.ndarray):
        """Return (label, confidence%)."""
        if not self._loaded['rootkit'] or self._rootkit_model is None:
            return None, 0.0
        try:
            x = np.asarray(feature_vector, dtype=np.float32).reshape(1, -1)
            pred = self._rootkit_model.predict(x)[0]
            proba = self._rootkit_model.predict_proba(x)[0]
            conf = self._confidence(self._rootkit_model, proba, pred)
            return self._rootkit_labels.get(int(pred), 'Unknown'), conf
        except Exception as e:
            logger.warning("Rootkit prediction error: %s", e)
            return None, 0.0

    # ── introspection ────────────────────────────────────────────────────
    @property
    def dos_loaded(self): return self._loaded['dos']
    @property
    def rootkit_loaded(self): return self._loaded['rootkit']
    @property
    def dos_n_features(self):
        if self._dos_model:
            return int(getattr(self._dos_model, 'n_features_in_', len(self._dos_features)))
        # Model not loaded yet — fall back to config list length, then to the known CICIDS2017 default
        return len(self._dos_features) or int(self._meta.get('dos', {}).get('n_features', 82))
    @property
    def rootkit_n_features(self): return self._rootkit_n_features
    @property
    def dos_features(self): return self._dos_features
    @property
    def meta(self): return self._meta

    def model_meta(self, kind: str) -> dict:
        """Metadata for 'dos' or 'rootkit' (algorithm, dataset, accuracy…)."""
        return dict(self._meta.get(kind, {}))


_instance = None
def get_model_loader():
    global _instance
    if _instance is None:
        _instance = ModelLoader()
    return _instance
