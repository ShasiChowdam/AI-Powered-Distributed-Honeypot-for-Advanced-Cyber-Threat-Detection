import os
import logging
import threading
import json
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_from_directory, abort
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename
from sqlalchemy import func, desc, or_
import jinja2

# Import db from extensions
from extensions import db

# Import for ML comparison
import ml_compare

# Configure logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

def create_app(test_config=None):
    """Create and configure the Flask application"""
    # Create the Flask instance
    app = Flask(__name__)
    
    # Load default config
    app.secret_key = os.environ.get("SESSION_SECRET", "dev_secret_key")
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
    
    # Configure the database
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///honeypot.db")
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_recycle": 300,
        "pool_pre_ping": True,
    }
    app.config["UPLOAD_FOLDER"] = os.path.join(os.getcwd(), "uploads")
    app.config["LOGS_FOLDER"] = os.path.join(os.getcwd(), "logs")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max file size
    
    # Override with test config if provided
    if test_config:
        app.config.update(test_config)
    
    # Ensure directories exist
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["LOGS_FOLDER"], exist_ok=True)
    
    # Initialize the app with the extension
    db.init_app(app)
    
    return app

# Create the Flask application
app = create_app()

# Add Jinja2 utility functions
@app.template_filter('datetime')
def format_datetime(value, format='%Y-%m-%d %H:%M:%S'):
    if value is None:
        return ""
    return value.strftime(format)

@app.context_processor
def utility_processor():
    def now():
        return datetime.now()
    return dict(now=now)

# Import modules after app initialization to avoid circular imports
from classifier import classify_log
from ipfs_upload import upload_to_ipfs
from web3_store import store_on_blockchain, get_transaction_url
from models import LogAnalysis, HoneypotNode, LogWatcherConfig

# Initialize database function
def init_database():
    """Initialize database and create required tables, nodes, and configurations."""
    try:
        # Create all tables
        db.create_all()
        
        # Create default nodes if they don't exist
        default_nodes = [
            {"node_name": "node1", "ip_address": "192.168.1.101", "location": "New York"},
            {"node_name": "node2", "ip_address": "192.168.1.102", "location": "London"},
            {"node_name": "node3", "ip_address": "192.168.1.103", "location": "Tokyo"}
        ]
        
        for node_data in default_nodes:
            if not HoneypotNode.query.filter_by(node_name=node_data["node_name"]).first():
                node = HoneypotNode(
                    node_name=node_data["node_name"],
                    ip_address=node_data["ip_address"],
                    location=node_data["location"],
                    status="active",
                    last_seen=datetime.utcnow(),
                    created_at=datetime.utcnow()
                )
                db.session.add(node)
        
        # Create default watcher config if it doesn't exist
        if not LogWatcherConfig.query.first():
            config = LogWatcherConfig(
                watch_directory=app.config["LOGS_FOLDER"],
                auto_process=False,
                interval_seconds=300,
                last_check=datetime.utcnow()
            )
            db.session.add(config)
        
        # Commit all changes
        db.session.commit()
        logger.info("Database initialized successfully")
        
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error initializing database: {str(e)}")

# Create all tables and run init on startup
with app.app_context():
    try:
        db.create_all()
        init_database()
        logger.info("Initial database tables created and initialized")
    except Exception as e:
        logger.error(f"Error creating initial database tables: {str(e)}")

# Import the log watcher after models
from log_watcher import process_log_file, process_all_logs, start_watcher

# Create a background watcher thread if auto-process is enabled
with app.app_context():
    config = LogWatcherConfig.query.first()
    if config and config.auto_process:
        watcher_thread = threading.Thread(target=start_watcher, daemon=True)
        watcher_thread.start()

# Allowed file extensions
ALLOWED_EXTENSIONS = {"txt"}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def get_dashboard_stats():
    """Get statistics for the dashboard."""
    total_logs = LogAnalysis.query.count()
    total_nodes = HoneypotNode.query.count()
    attack_types = db.session.query(
        LogAnalysis.attack_type, 
        func.count(LogAnalysis.id).label('count')
    ).group_by(LogAnalysis.attack_type).order_by(desc('count')).all()
    
    # Get node activity - logs per node in the last 24 hours
    last_24h = datetime.utcnow() - timedelta(hours=24)
    node_activity = db.session.query(
        HoneypotNode.node_name,
        func.count(LogAnalysis.id).label('count')
    ).outerjoin(LogAnalysis).filter(
        True  # All nodes, even with no logs
    ).group_by(HoneypotNode.node_name).all()
    
    # Get severity distribution
    severity_distribution = db.session.query(
        LogAnalysis.severity,
        func.count(LogAnalysis.id).label('count')
    ).group_by(LogAnalysis.severity).all()
    
    # Get recent logs
    recent_logs = LogAnalysis.query.order_by(LogAnalysis.timestamp.desc()).limit(5).all()
    
    return {
        'total_logs': total_logs,
        'total_nodes': total_nodes,
        'attack_types': attack_types,
        'node_activity': node_activity,
        'severity_distribution': severity_distribution,
        'recent_logs': recent_logs
    }

@app.route("/")
def index():
    try:
        stats = get_dashboard_stats()
    except Exception as e:
        logger.error(f"Error getting dashboard stats: {str(e)}")
        # Provide default empty stats
        stats = {
            'total_logs': 0,
            'total_nodes': 0,
            'attack_types': [],
            'node_activity': [],
            'severity_distribution': [],
            'recent_logs': []
        }
    
    # Get recent logs for display
    recent_logs = LogAnalysis.query.order_by(LogAnalysis.timestamp.desc()).limit(10).all()
    
    return render_template("index.html", stats=stats, recent_logs=recent_logs)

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
        # Check if node was selected
        node_id = request.form.get("node_id")
        node = None
        if node_id:
            node = HoneypotNode.query.get(node_id)
            if not node:
                flash("Selected node not found.", "danger")
                return redirect(url_for("index"))
        
        # Secure the filename and save the file
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(filepath)
        
        # Read the file content
        with open(filepath, "r") as f:
            log_content = f.read()
        
        # Classify the log
        attack_type = classify_log(log_content)
        
        # Extract timestamp or use current time
        try:
            from log_watcher import extract_timestamp_from_log
            capture_time = extract_timestamp_from_log(log_content, datetime.utcnow())
        except:
            capture_time = datetime.utcnow()
        
        # Determine severity based on attack type
        severity = "high" if any(x in attack_type.lower() for x in ['injection', 'xss', 'ransomware']) else \
                "medium" if any(x in attack_type.lower() for x in ['brute', 'traversal', 'scanning']) else \
                "low"
        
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
            timestamp=datetime.utcnow(),
            capture_time=capture_time,
            severity=severity,
            node_id=node.id if node else None
        )
        db.session.add(new_analysis)
        db.session.commit()
        
        flash("Log analysis completed successfully!", "success")
        
        # Return analysis details
        return render_template("view_analysis.html", 
                              analysis=new_analysis, 
                              log_content=log_content, 
                              log_preview=log_content[:500] + "..." if len(log_content) > 500 else log_content)
    
    except Exception as e:
        logger.error(f"Error processing file: {str(e)}")
        flash(f"Error processing file: {str(e)}", "danger")
        return redirect(url_for("index"))

@app.route("/history")
def history():
    page = request.args.get('page', 1, type=int)
    per_page = 10
    
    # Filter parameters
    node_id = request.args.get('node_id', type=int)
    attack_type = request.args.get('attack_type')
    severity = request.args.get('severity')
    
    # Build query with filters
    query = LogAnalysis.query
    
    if node_id:
        query = query.filter(LogAnalysis.node_id == node_id)
    
    if attack_type:
        query = query.filter(LogAnalysis.attack_type == attack_type)
        
    if severity:
        query = query.filter(LogAnalysis.severity == severity)
    
    # Get paginated results
    pagination = query.order_by(LogAnalysis.timestamp.desc()).paginate(page=page, per_page=per_page)
    analyses = pagination.items
    
    # Get filter options
    nodes = HoneypotNode.query.all()
    attack_types = db.session.query(LogAnalysis.attack_type).distinct().all()
    
    return render_template(
        "history.html", 
        analyses=analyses, 
        pagination=pagination,
        nodes=nodes,
        attack_types=[at[0] for at in attack_types],
        severity_levels=["low", "medium", "high"],
        selected_node=node_id,
        selected_attack_type=attack_type,
        selected_severity=severity
    )

@app.route("/analysis/<int:id>")
def view_analysis(id):
    analysis = LogAnalysis.query.get_or_404(id)
    
    # Try to read the log file
    try:
        if os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], analysis.filename)):
            filepath = os.path.join(app.config["UPLOAD_FOLDER"], analysis.filename)
        elif os.path.exists(os.path.join(app.config["LOGS_FOLDER"], analysis.filename)):
            filepath = os.path.join(app.config["LOGS_FOLDER"], analysis.filename)
        else:
            raise FileNotFoundError(f"Log file not found: {analysis.filename}")
            
        with open(filepath, "r") as f:
            log_content = f.read()
    except Exception as e:
        log_content = f"Error reading log file: {str(e)}"
    
    log_preview = log_content[:500] + "..." if len(log_content) > 500 else log_content
    
    return render_template("view_analysis.html", analysis=analysis, log_content=log_content, log_preview=log_preview)

@app.route("/admin")
def admin_dashboard():
    try:
        # Get statistics
        stats = get_dashboard_stats()
        
        # Get nodes
        nodes = HoneypotNode.query.all()
        
        # Get log watcher config
        watcher_config = LogWatcherConfig.query.first()
        if not watcher_config:
            watcher_config = LogWatcherConfig(
                watch_directory=app.config["LOGS_FOLDER"],
                auto_process=False,
                interval_seconds=300
            )
            db.session.add(watcher_config)
            db.session.commit()
    except Exception as e:
        logger.error(f"Error in admin dashboard: {str(e)}")
        # Provide default values
        stats = {
            'total_logs': 0,
            'total_nodes': 0,
            'attack_types': [],
            'node_activity': [],
            'severity_distribution': [],
            'recent_logs': []
        }
        nodes = []
        watcher_config = LogWatcherConfig(
            watch_directory=app.config["LOGS_FOLDER"],
            auto_process=False,
            interval_seconds=300
        )
    
    return render_template("admin.html", 
                           stats=stats, 
                           recent_logs=stats.get('recent_logs', []), 
                           nodes=nodes,
                           watcher_config=watcher_config)

@app.route("/admin/nodes")
def admin_nodes():
    nodes = HoneypotNode.query.all()
    return render_template("admin_nodes.html", nodes=nodes)

@app.route("/admin/nodes/add", methods=["POST"])
def add_node():
    node_name = request.form.get("node_name")
    ip_address = request.form.get("ip_address")
    location = request.form.get("location")
    
    if not node_name:
        flash("Node name is required", "danger")
        return redirect(url_for("admin_nodes"))
    
    if HoneypotNode.query.filter_by(node_name=node_name).first():
        flash(f"Node {node_name} already exists", "danger")
        return redirect(url_for("admin_nodes"))
    
    node = HoneypotNode(
        node_name=node_name,
        ip_address=ip_address,
        location=location,
        status="active"
    )
    db.session.add(node)
    db.session.commit()
    
    flash(f"Node {node_name} added successfully", "success")
    return redirect(url_for("admin_nodes"))

@app.route("/admin/nodes/delete/<int:id>", methods=["POST"])
def delete_node(id):
    node = HoneypotNode.query.get_or_404(id)
    node_name = node.node_name
    
    # Check if node has logs
    if node.logs.count() > 0:
        flash(f"Cannot delete node {node_name} because it has logs associated with it", "danger")
        return redirect(url_for("admin_nodes"))
    
    db.session.delete(node)
    db.session.commit()
    
    flash(f"Node {node_name} deleted successfully", "success")
    return redirect(url_for("admin_nodes"))

@app.route("/admin/watcher", methods=["POST"])
def update_watcher():
    auto_process = request.form.get("auto_process") == "on"
    interval = request.form.get("interval", type=int)
    
    if not interval or interval < 10:
        flash("Interval must be at least 10 seconds", "danger")
        return redirect(url_for("admin_dashboard"))
    
    config = LogWatcherConfig.query.first()
    if not config:
        config = LogWatcherConfig(
            watch_directory=app.config["LOGS_FOLDER"],
            auto_process=auto_process,
            interval_seconds=interval
        )
        db.session.add(config)
    else:
        config.auto_process = auto_process
        config.interval_seconds = interval
    
    db.session.commit()
    
    # If auto-process was enabled, start the watcher in a thread
    if auto_process and not getattr(app, 'watcher_thread', None):
        app.watcher_thread = threading.Thread(target=start_watcher, daemon=True)
        app.watcher_thread.start()
    
    flash("Log watcher configuration updated", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/process_logs", methods=["POST"])
def process_logs_route():
    try:
        processed_logs = process_all_logs()
        if processed_logs:
            flash(f"Successfully processed {len(processed_logs)} log files", "success")
        else:
            flash("No new log files to process", "info")
    except Exception as e:
        logger.error(f"Error processing logs: {str(e)}")
        flash(f"Error processing logs: {str(e)}", "danger")
    
    return redirect(url_for("admin_dashboard"))

@app.route("/sample_logs")
def sample_log():
    """Show available sample logs for download."""
    # Get a list of all sample log files
    sample_log_files = []
    
    # Main sample log
    sample_log_files.append({
        "filename": "honeypot_logs.txt",
        "node": "demo-node",
        "description": "General honeypot logs with various attack patterns",
        "size": "4.2 KB"
    })
    
    # Node-specific sample logs if they exist
    for i in range(1, 4):
        filename = f"honeypot_logs_node{i}.txt"
        if os.path.exists(filename):
            sample_log_files.append({
                "filename": filename,
                "node": f"node{i}",
                "description": f"Logs from honeypot node {i}",
                "size": f"{os.path.getsize(filename) / 1024:.1f} KB"
            })
    
    return render_template("sample_logs.html", sample_logs=sample_log_files)

@app.route("/download_sample_log/<filename>")
def download_sample_log(filename):
    """Download a specific sample log file."""
    # Only allow downloading files with honeypot_logs in the name for security
    if "honeypot_logs" not in filename:
        abort(404)
    
    # Set the download headers for .txt files
    return send_from_directory(".", filename, 
                              as_attachment=True,
                              mimetype="text/plain")

@app.route("/node_logs/<node_name>")
def node_logs(node_name):
    """View logs from a specific node."""
    node = HoneypotNode.query.filter_by(node_name=node_name).first_or_404()
    logs = LogAnalysis.query.filter_by(node_id=node.id).order_by(LogAnalysis.timestamp.desc()).all()
    
    return render_template("node_logs.html", node=node, logs=logs)

@app.route("/search")
def search_logs():
    """Search logs by query string."""
    query = request.args.get("q", "")
    if not query:
        return redirect(url_for("history"))
    
    # Search in attack type and filename
    results = LogAnalysis.query.filter(
        or_(
            LogAnalysis.attack_type.ilike(f"%{query}%"),
            LogAnalysis.filename.ilike(f"%{query}%")
        )
    ).order_by(LogAnalysis.timestamp.desc()).all()
    
    return render_template("search_results.html", query=query, results=results)

@app.route("/api/stats")
def api_stats():
    """API endpoint for dashboard stats."""
    stats = get_dashboard_stats()
    
    # Format for API
    api_stats = {
        'total_logs': stats['total_logs'],
        'total_nodes': stats['total_nodes'],
        'attack_types': [{'name': at[0], 'count': at[1]} for at in stats['attack_types']],
        'node_activity': [{'name': na[0], 'count': na[1]} for na in stats['node_activity']],
        'severity_distribution': [{'level': sd[0], 'count': sd[1]} for sd in stats['severity_distribution']]
    }
    
    return jsonify(api_stats)

@app.route("/ml_comparison")
def ml_comparison():
    """Show the ML comparison page."""
    # Check if there are any existing comparison results
    comparison_dir = os.path.join(os.path.dirname(__file__), 'static', 'comparison_results')
    os.makedirs(comparison_dir, exist_ok=True)
    
    # Find the most recent results if they exist
    report_path = None
    chart_path = None
    results_path = None
    
    report_files = [f for f in os.listdir(comparison_dir) if f.startswith('evaluation_report_')]
    if report_files:
        report_files.sort(reverse=True)  # Sort by name (which includes timestamp)
        report_filename = report_files[0]
        report_path = os.path.join(comparison_dir, report_filename)
        
        # Find matching chart
        timestamp = report_filename.split('evaluation_report_')[1].split('.md')[0]
        chart_filename = f"comparison_chart_{timestamp}.png"
        if os.path.exists(os.path.join(comparison_dir, chart_filename)):
            chart_path = os.path.join(comparison_dir, chart_filename)
        
        # Find matching results
        results_filename = f"comparison_results_{timestamp}.json"
        if os.path.exists(os.path.join(comparison_dir, results_filename)):
            results_path = os.path.join(comparison_dir, results_filename)
            with open(results_path, 'r') as f:
                results = json.load(f)
            
            return render_template(
                'ml_comparison.html', 
                report_path=report_path,
                report_filename=report_filename,
                chart_path=chart_path,
                chart_filename=chart_filename,
                results=results,
                attack_types=ml_compare.ATTACK_TYPES
            )
    
    # If no results exist yet
    return render_template('ml_comparison.html', report_path=None)

@app.route("/run_ml_comparison", methods=["POST"])
def run_ml_comparison():
    """Run ML comparison and display results."""
    try:
        # Get parameters from form
        num_samples = int(request.form.get('samples', 100))
        test_size = float(request.form.get('test_size', 0.3))
        seed = int(request.form.get('seed', 42))
        
        # Run comparison
        results, report_path, chart_path = ml_compare.run_comparison(
            num_samples=num_samples,
            test_size=test_size,
            seed=seed
        )
        
        # Move files to static directory for web access
        static_dir = os.path.join(os.path.dirname(__file__), 'static', 'comparison_results')
        os.makedirs(static_dir, exist_ok=True)
        
        # Get filenames
        report_filename = os.path.basename(report_path)
        chart_filename = os.path.basename(chart_path)
        results_filename = os.path.basename(os.path.dirname(report_path)) + f"/comparison_results_{report_filename.split('evaluation_report_')[1].split('.md')[0]}.json"
        
        # Copy files if not already in static directory
        if not os.path.dirname(report_path) == static_dir:
            import shutil
            shutil.copy(report_path, os.path.join(static_dir, report_filename))
            shutil.copy(chart_path, os.path.join(static_dir, chart_filename))
            
            # Save results as JSON for the template
            with open(os.path.join(static_dir, os.path.basename(results_filename)), 'w') as f:
                json.dump(results, f, indent=2)
        
        flash('ML comparison completed successfully!', 'success')
        
        return render_template(
            'ml_comparison.html', 
            report_path=report_path,
            report_filename=report_filename,
            chart_path=chart_path,
            chart_filename=chart_filename,
            results=results,
            attack_types=ml_compare.ATTACK_TYPES
        )
        
    except Exception as e:
        logger.error(f"Error running ML comparison: {str(e)}")
        flash(f'Error running ML comparison: {str(e)}', 'danger')
        return redirect(url_for('ml_comparison'))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
