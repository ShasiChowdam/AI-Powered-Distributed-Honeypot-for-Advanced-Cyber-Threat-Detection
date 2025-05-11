# Local Setup Guide

This document provides detailed instructions for setting up and running the Honeypot Log Analysis System locally in PyCharm.

## Required Dependencies

The following Python packages are required:

```
Flask>=2.3.0
Flask-SQLAlchemy>=3.0.0
email-validator>=2.0.0
Jinja2>=3.0.0
matplotlib>=3.10.0
numpy>=2.0.0
psycopg2-binary>=2.9.0 (optional, for PostgreSQL support)
requests>=2.25.0
scikit-learn>=1.0.0
SQLAlchemy>=2.0.0
web3>=6.0.0
Werkzeug>=2.0.0
```

## Step-by-Step Local Setup

1. **Create a virtual environment**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

2. **Install the dependencies**:
   ```bash
   pip install Flask Flask-SQLAlchemy email-validator Jinja2 matplotlib numpy requests scikit-learn SQLAlchemy web3 Werkzeug
   pip install psycopg2-binary  # Optional, for PostgreSQL
   ```

3. **Run the application**:
   ```bash
   python main.py
   ```

## Database Configuration

By default, the application uses SQLite for local development. The database file will be created at the project root as `honeypot.db`.

If you want to use PostgreSQL:

1. Install PostgreSQL on your machine
2. Create a new database
3. Set the `DATABASE_URL` environment variable:
   ```
   export DATABASE_URL=postgresql://username:password@localhost:5432/your_database_name
   ```
   On Windows:
   ```
   set DATABASE_URL=postgresql://username:password@localhost:5432/your_database_name
   ```

## Troubleshooting

### Circular Import Issues

If you encounter circular import errors:

1. Make sure you're using the latest version of the code with the fixed import structure
2. The application uses a proper Flask factory pattern with the DB initialization in `extensions.py`
3. The correct import order is crucial - all model imports should come after the Flask app and DB initialization

### PostgreSQL Connection Issues

If you have trouble connecting to PostgreSQL:

1. Verify your PostgreSQL server is running
2. Check that your connection string is correct
3. Make sure your user has the necessary permissions
4. Try connecting with a PostgreSQL client to verify credentials

### Package Dependencies

If you get ModuleNotFoundError for any imports:

1. Make sure you're in your virtual environment
2. Check if the package is installed with `pip list`
3. Install any missing packages with `pip install package_name`

## Running Tests

The application does not currently have formal tests, but you can test the ML comparison functionality by running:

```bash
python ml_compare.py
```

This will generate comparison results in the `comparison_results` directory.

## File Storage

The application creates several directories for file storage:

- `uploads/` - For uploaded log files
- `logs/` - For honeypot log files
- `static/comparison_results/` - For ML comparison results

These directories are created automatically if they don't exist.