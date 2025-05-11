from extensions import db
from datetime import datetime
from sqlalchemy import func

class HoneypotNode(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    node_name = db.Column(db.String(100), nullable=False, unique=True)
    ip_address = db.Column(db.String(45), nullable=True)
    location = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(20), default="active")
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationship with LogAnalysis
    logs = db.relationship('LogAnalysis', back_populates='node', lazy='dynamic')
    
    def __repr__(self):
        return f"<HoneypotNode {self.node_name}>"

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
    capture_time = db.Column(db.DateTime, nullable=True)
    processing_status = db.Column(db.String(20), default="completed")
    severity = db.Column(db.String(20), default="medium")
    
    # Node relationship
    node_id = db.Column(db.Integer, db.ForeignKey('honeypot_node.id'), nullable=True)
    node = db.relationship('HoneypotNode', back_populates='logs')
    
    def __repr__(self):
        return f"<LogAnalysis {self.filename} - {self.attack_type}>"
    
    @classmethod
    def get_attack_stats(cls):
        return db.session.query(
            cls.attack_type, 
            func.count(cls.id).label('count')
        ).group_by(cls.attack_type).order_by(func.count(cls.id).desc()).all()
    
    @classmethod
    def get_node_stats(cls):
        return db.session.query(
            HoneypotNode.node_name,
            func.count(cls.id).label('count')
        ).join(HoneypotNode).group_by(HoneypotNode.node_name).order_by(func.count(cls.id).desc()).all()

class LogWatcherConfig(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    watch_directory = db.Column(db.String(255), nullable=False)
    auto_process = db.Column(db.Boolean, default=False)
    interval_seconds = db.Column(db.Integer, default=300)  # 5 minutes
    last_check = db.Column(db.DateTime, default=datetime.utcnow)
    
    def __repr__(self):
        return f"<LogWatcherConfig {self.watch_directory}>"
