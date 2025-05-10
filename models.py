from app import db
from datetime import datetime

class LogAnalysis(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    attack_type = db.Column(db.String(100), nullable=False)
    ipfs_hash = db.Column(db.String(100), nullable=False)
    ipfs_url = db.Column(db.String(255), nullable=False)
    tx_hash = db.Column(db.String(100), nullable=False)
    tx_url = db.Column(db.String(255), nullable=False)
    contract_address = db.Column(db.String(100), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    def __repr__(self):
        return f"<LogAnalysis {self.filename} - {self.attack_type}>"
