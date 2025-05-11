import os
import time
import logging
import glob
from datetime import datetime
from app import db, app
from models import LogAnalysis, HoneypotNode, LogWatcherConfig
from classifier import classify_log
from ipfs_upload import upload_to_ipfs
from web3_store import store_on_blockchain, get_transaction_url

# Configure logging
logger = logging.getLogger(__name__)

def extract_node_from_filename(filename):
    """
    Extract node information from the filename.
    Example: honeypot_logs_node1.txt -> node1
    """
    try:
        # Handle different filename patterns
        if '_node' in filename:
            node_name = filename.split('_node')[1].split('.')[0]
            return f"node{node_name}"
        elif 'node' in filename:
            node_name = ''.join(c for c in filename if c.isdigit())
            return f"node{node_name}" if node_name else "unknown"
        else:
            return "unknown"
    except Exception as e:
        logger.error(f"Error extracting node from filename: {str(e)}")
        return "unknown"

def extract_timestamp_from_log(log_content, default=None):
    """
    Extract the timestamp from the log content.
    Returns the datetime object if found, or the default value if not.
    """
    try:
        # Look for common timestamp patterns in the first few lines
        lines = log_content.split('\n')[:5]  # Check first 5 lines
        
        for line in lines:
            # Common format: Apr 15 2023 08:23:14
            if len(line) > 20:  # Ensure line is long enough
                date_part = line[:20]  # Extract potential date part
                try:
                    # Try to parse the date
                    dt = datetime.strptime(date_part.strip(), "%b %d %Y %H:%M:%S")
                    return dt
                except ValueError:
                    pass
        
        return default
    except Exception as e:
        logger.error(f"Error extracting timestamp from log: {str(e)}")
        return default

def process_log_file(filepath, node_name=None):
    """
    Process a single log file and store the results in the database.
    """
    try:
        filename = os.path.basename(filepath)
        
        # Extract node name from filename if not provided
        if not node_name:
            node_name = extract_node_from_filename(filename)
        
        # Get or create the node
        node = HoneypotNode.query.filter_by(node_name=node_name).first()
        if not node:
            node = HoneypotNode(
                node_name=node_name,
                status="active",
                last_seen=datetime.utcnow()
            )
            db.session.add(node)
            db.session.commit()
        else:
            # Update last seen timestamp
            node.last_seen = datetime.utcnow()
            db.session.commit()
        
        # Read the file content
        with open(filepath, "r") as f:
            log_content = f.read()
        
        # Extract capture timestamp from log
        capture_time = extract_timestamp_from_log(log_content, default=datetime.utcnow())
        
        # Classify the log
        attack_type = classify_log(log_content)
        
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
            processing_status="completed",
            severity=severity,
            node_id=node.id
        )
        db.session.add(new_analysis)
        db.session.commit()
        
        logger.info(f"Successfully processed log file: {filename} from node {node_name}")
        return new_analysis
    
    except Exception as e:
        logger.error(f"Error processing log file {filepath}: {str(e)}")
        return None

def scan_directory(directory, processed_files=None):
    """
    Scan a directory for log files and process them.
    Returns a list of processed files.
    """
    if processed_files is None:
        processed_files = []
    
    try:
        # Get all .txt files in the directory
        log_files = glob.glob(os.path.join(directory, "*.txt"))
        newly_processed = []
        
        for filepath in log_files:
            if filepath not in processed_files:
                analysis = process_log_file(filepath)
                if analysis:
                    processed_files.append(filepath)
                    newly_processed.append(analysis)
        
        return newly_processed, processed_files
    
    except Exception as e:
        logger.error(f"Error scanning directory {directory}: {str(e)}")
        return [], processed_files

def start_watcher(interval=300):
    """
    Start the log watcher with a given interval (in seconds).
    This should be run in a separate thread or process.
    """
    logger.info(f"Starting log watcher with interval {interval} seconds")
    processed_files = []
    
    try:
        with app.app_context():
            # Get watcher configuration
            config = LogWatcherConfig.query.first()
            if not config:
                # Create default configuration
                watch_dir = os.path.join(os.getcwd(), "logs")
                os.makedirs(watch_dir, exist_ok=True)
                
                config = LogWatcherConfig(
                    watch_directory=watch_dir,
                    auto_process=True,
                    interval_seconds=interval
                )
                db.session.add(config)
                db.session.commit()
            
            interval = config.interval_seconds
            watch_dir = config.watch_directory
            
            if not os.path.exists(watch_dir):
                os.makedirs(watch_dir, exist_ok=True)
            
            while config.auto_process:
                logger.info(f"Scanning directory: {watch_dir}")
                
                # Update last check time
                config.last_check = datetime.utcnow()
                db.session.commit()
                
                # Scan for new files
                _, processed_files = scan_directory(watch_dir, processed_files)
                
                # Sleep for the interval
                time.sleep(interval)
                
                # Refresh configuration from database
                db.session.refresh(config)
    
    except Exception as e:
        logger.error(f"Error in log watcher: {str(e)}")

def process_all_logs():
    """
    Process all unprocessed log files in the watched directory.
    This can be triggered manually through the UI.
    """
    try:
        with app.app_context():
            # Get watcher configuration
            config = LogWatcherConfig.query.first()
            if not config:
                watch_dir = os.path.join(os.getcwd(), "logs")
                os.makedirs(watch_dir, exist_ok=True)
                
                config = LogWatcherConfig(
                    watch_directory=watch_dir,
                    auto_process=False,
                    interval_seconds=300
                )
                db.session.add(config)
                db.session.commit()
            
            watch_dir = config.watch_directory
            
            if not os.path.exists(watch_dir):
                os.makedirs(watch_dir, exist_ok=True)
            
            # Update last check time
            config.last_check = datetime.utcnow()
            db.session.commit()
            
            # Scan for new files
            newly_processed, _ = scan_directory(watch_dir, [])
            
            return newly_processed
    
    except Exception as e:
        logger.error(f"Error processing all logs: {str(e)}")
        return []

if __name__ == "__main__":
    # This allows running the watcher standalone
    start_watcher()