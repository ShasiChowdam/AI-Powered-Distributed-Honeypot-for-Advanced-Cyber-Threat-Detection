# AI-Driven Distributed Honeypot Log Analysis System

A distributed honeypot log analysis system leveraging advanced technologies for comprehensive cybersecurity monitoring and threat intelligence.

## Key Features

- AI-powered threat classification with rule-based and ML models
- IPFS decentralized storage for log persistence
- Blockchain-based log integrity verification
- Real-time monitoring and visualization tools
- Multi-node honeypot support
- ML comparison tools for academic analysis

## Setup Instructions for Local Development in PyCharm

### Prerequisites

- Python 3.10+ installed
- PyCharm IDE
- Git (optional, for cloning the repository)

### Step 1: Clone or Download the Repository

```bash
git clone <repository-url>
# or download and extract the ZIP file
```

### Step 2: Open the Project in PyCharm

1. Open PyCharm
2. Select "Open" and navigate to the project directory
3. Wait for PyCharm to index the files

### Step 3: Set Up a Virtual Environment

1. In PyCharm, go to File → Settings → Project → Python Interpreter
2. Click the gear icon and select "Add"
3. Choose "Virtual Environment" and create a new one
4. Make sure to select Python 3.10+ as the base interpreter

### Step 4: Install Dependencies

```bash
# With the virtual environment activated:
pip install -r requirements.txt
```

Or install directly from `pyproject.toml`:

```bash
pip install .
```

### Step 5: Database Setup

The system is configured to use SQLite by default for local development, which requires no additional setup. If you prefer to use PostgreSQL locally:

1. Install PostgreSQL on your machine
2. Create a new database for the project
3. Set the `DATABASE_URL` environment variable in your PyCharm run configuration:

```
DATABASE_URL=postgresql://username:password@localhost:5432/your_database_name
```

### Step 6: Run the Application

1. In PyCharm, create a new Run Configuration:
   - Set the script path to `main.py`
   - Ensure the virtual environment is selected
   - Add any required environment variables

2. Run the application by clicking the Play button or using `Shift+F10`

3. Open your browser and navigate to `http://127.0.0.1:5000`

## Project Structure

- `app.py` - Main Flask application file
- `main.py` - Entry point for the application
- `models.py` - Database models for honeypot nodes and logs
- `classifier.py` - Rule-based attack classification
- `ml_baseline.py` - Machine learning classifier for comparison
- `ml_compare.py` - Tools to compare rule-based and ML classifiers
- `ipfs_upload.py` - IPFS integration for decentralized storage
- `web3_store.py` - Blockchain integration for log integrity
- `log_watcher.py` - Monitors and processes new log files
- `extensions.py` - Flask extensions and shared components
- `static/` - Static files (CSS, JS, images)
- `templates/` - Jinja2 templates for the web interface
- `uploads/` - Directory for uploaded log files
- `logs/` - Directory for honeypot log files

## Notes for Local Development

- The system uses mock data for IPFS and blockchain when API keys are not available, allowing for complete local testing without external dependencies.
- Log files are stored locally in the `logs/` directory.
- The system automatically initializes a SQLite database at `honeypot.db` in the project root if no PostgreSQL connection is provided.
- Database migrations are handled automatically on startup.

## Key Routes

- `/` - Main dashboard with statistics
- `/history` - Log analysis history
- `/analysis/<id>` - View individual analysis details
- `/admin` - Admin dashboard for system settings
- `/admin/nodes` - Manage honeypot nodes
- `/ml_comparison` - Compare rule-based and ML classifiers