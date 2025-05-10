import os
import logging
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

# Configure logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

# Base class for SQLAlchemy models
class Base(DeclarativeBase):
    pass

# Initialize SQLAlchemy with the Base class
db = SQLAlchemy(model_class=Base)

# Create Flask application
app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "dev_secret_key")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Configure the database
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///honeypot.db")
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}
app.config["UPLOAD_FOLDER"] = os.path.join(os.getcwd(), "uploads")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Initialize the app with the extension
db.init_app(app)

# Import modules after app initialization to avoid circular imports
from classifier import classify_log
from ipfs_upload import upload_to_ipfs
from web3_store import store_on_blockchain, get_transaction_url
from models import LogAnalysis

# Create all tables
with app.app_context():
    db.create_all()

# Allowed file extensions
ALLOWED_EXTENSIONS = {"txt"}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload_file():
    # Check if a file was uploaded
    if "file" not in request.files:
        flash("No file part", "danger")
        return redirect(request.url)
    
    file = request.files["file"]
    
    # Check if file is empty
    if file.filename == "":
        flash("No file selected", "danger")
        return redirect(request.url)
    
    # Check if file is valid
    if not file or not allowed_file(file.filename):
        flash("Invalid file type. Only TXT files are allowed.", "danger")
        return redirect(request.url)
    
    try:
        # Secure the filename and save the file
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(filepath)
        
        # Read the file content
        with open(filepath, "r") as f:
            log_content = f.read()
        
        # Classify the log
        attack_type = classify_log(log_content)
        
        # Upload to IPFS
        ipfs_hash, ipfs_url = upload_to_ipfs(log_content)
        
        # Store on blockchain
        tx_hash, contract_address = store_on_blockchain(ipfs_hash)
        
        # Get transaction URL
        tx_url = get_transaction_url(tx_hash)
        
        # Store in database
        new_analysis = LogAnalysis(
            filename=filename,
            attack_type=attack_type,
            ipfs_hash=ipfs_hash,
            ipfs_url=ipfs_url,
            tx_hash=tx_hash,
            tx_url=tx_url,
            contract_address=contract_address,
            timestamp=datetime.utcnow()
        )
        db.session.add(new_analysis)
        db.session.commit()
        
        flash("Log analysis completed successfully!", "success")
        
        # Return analysis details
        return render_template("index.html", 
                              analysis=new_analysis, 
                              log_content=log_content, 
                              log_preview=log_content[:500] + "..." if len(log_content) > 500 else log_content)
    
    except Exception as e:
        logger.error(f"Error processing file: {str(e)}")
        flash(f"Error processing file: {str(e)}", "danger")
        return redirect(url_for("index"))

@app.route("/history")
def history():
    analyses = LogAnalysis.query.order_by(LogAnalysis.timestamp.desc()).all()
    return render_template("history.html", analyses=analyses)

@app.route("/analysis/<int:id>")
def view_analysis(id):
    analysis = LogAnalysis.query.get_or_404(id)
    
    # Try to read the log file
    try:
        filepath = os.path.join(app.config["UPLOAD_FOLDER"], analysis.filename)
        with open(filepath, "r") as f:
            log_content = f.read()
    except Exception as e:
        log_content = f"Error reading log file: {str(e)}"
    
    log_preview = log_content[:500] + "..." if len(log_content) > 500 else log_content
    
    return render_template("index.html", analysis=analysis, log_content=log_content, log_preview=log_preview)

@app.route("/sample_log")
def sample_log():
    return send_from_directory(".", "honeypot_logs.txt")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
