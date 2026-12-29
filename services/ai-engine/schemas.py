from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

FEATURE_NAMES = [
    "Flow Duration", "Flow Bytes/s", "Flow Packets/s", "Fwd IAT Total",
    "Bwd IAT Total", "Fwd Header Length", "Fwd Header Length.1", "Flow IAT Max",
    "Fwd IAT Max", "Idle Max", "Idle Mean", "Idle Min", "Bwd IAT Max",
    "Bwd IAT Mean", "Fwd IAT Mean", "Bwd IAT Min", "Fwd IAT Min", "Flow IAT Std",
    "Subflow Bwd Bytes", "Total Length of Bwd Packets", "Fwd IAT Std", "Idle Std",
    "Flow IAT Mean", "Bwd IAT Std", "Bwd Header Length"
]

class SourceMeta(BaseModel):
    sensor: str = Field(default="lab-ingestor")
    src_ip: str = Field(default="192.168.56.101")
    src_port: int = Field(default=51234)
    dst_ip: str = Field(default="172.28.0.10")
    dst_port: int = Field(default=22)
    protocol: str = Field(default="TCP")
    flow_id: Optional[int] = None
    signature: Optional[str] = None

class PredictRequest(BaseModel):
    features: Dict[str, float] = Field(..., description="Mapping 25 fitur CICIDS2017 ke nilainya")
    source: Optional[SourceMeta] = Field(default_factory=SourceMeta)

class XAIFeature(BaseModel):
    feature: str
    shap_value: float

class MitreInfo(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str

class PredictionInfo(BaseModel):
    model_version: str
    label: str
    threat_score: float
    threshold_used: float
    is_anomaly: bool

class ResponsePolicy(BaseModel):
    policy: str
    action: str
    whitelist_hit: bool
    requires_hitl: bool

class AlertResponse(BaseModel):
    alert_id: str
    timestamp: str
    source: SourceMeta
    prediction: PredictionInfo
    xai: Dict[str, Any]
    mitre_attack: MitreInfo
    response: ResponsePolicy
    latency_ms: float