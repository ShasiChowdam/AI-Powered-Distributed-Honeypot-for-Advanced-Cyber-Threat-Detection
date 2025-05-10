import re
import logging

# Configure logging
logger = logging.getLogger(__name__)

# Dictionary of attack patterns
ATTACK_PATTERNS = {
    "SSH Brute Force": [
        r"Failed password for .+ from .+ port \d+",
        r"Invalid user .+ from .+",
        r"authentication failure",
        r"Failed login from"
    ],
    "SQL Injection Attempt": [
        r"SELECT.*FROM",
        r"UNION.*SELECT",
        r"INSERT.*INTO",
        r"DROP.*TABLE",
        r"'--",
        r"admin'--",
        r"OR 1=1"
    ],
    "Command Injection": [
        r";.*\b(sh|bash|cmd|powershell)\b",
        r"`.*`",
        r"\|.*\b(cat|ls|dir|wget|curl)\b",
        r";&",
        r"\b(nc|netcat|ncat)\b.*-e"
    ],
    "Cross-Site Scripting (XSS)": [
        r"<script>",
        r"javascript:",
        r"onerror=",
        r"onload=",
        r"eval\(",
        r"document\.cookie"
    ],
    "Directory Traversal": [
        r"\.\.\/",
        r"\.\.\\",
        r"\/etc\/passwd",
        r"C:\\Windows"
    ],
    "Port Scanning": [
        r"scan",
        r"nmap",
        r"multiple connection attempts",
        r"sequential connections to ports"
    ],
    "Malware Upload": [
        r"\.exe",
        r"\.dll",
        r"\.sh",
        r"\.bat",
        r"\.ps1",
        r"upload.*malicious",
        r"malware detected"
    ],
    "Ransomware Activity": [
        r"encrypt",
        r"ransom",
        r"\.locked",
        r"bitcoin",
        r"payment"
    ],
    "DoS/DDoS Attack": [
        r"flood",
        r"denial of service",
        r"DoS",
        r"DDoS",
        r"excessive requests",
        r"rate limit exceeded"
    ]
}

def classify_log(log_content):
    """
    Classifies the type of attack based on patterns in the log content.
    
    Args:
        log_content (str): The content of the log file to analyze
        
    Returns:
        str: The detected attack type or "Unknown Attack" if not recognized
    """
    try:
        # Convert to lowercase for case-insensitive matching
        log_lower = log_content.lower()
        
        # Dictionary to store the count of matches for each attack type
        match_counts = {}
        
        # Check for each attack pattern in the log
        for attack_type, patterns in ATTACK_PATTERNS.items():
            count = 0
            for pattern in patterns:
                # Count matches for the pattern
                matches = re.findall(pattern, log_content, re.IGNORECASE)
                count += len(matches)
            
            if count > 0:
                match_counts[attack_type] = count
        
        # If no known attack patterns are found
        if not match_counts:
            return "Unknown Attack"
        
        # Return the attack type with the most matches
        return max(match_counts.items(), key=lambda x: x[1])[0]
    
    except Exception as e:
        logger.error(f"Error in attack classification: {str(e)}")
        return "Classification Error"
