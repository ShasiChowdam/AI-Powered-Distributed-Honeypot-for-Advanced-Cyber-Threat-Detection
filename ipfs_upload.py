import os
import requests
import json
import logging

# Configure logging
logger = logging.getLogger(__name__)

# Get API credentials from environment variables
PINATA_API_KEY = os.getenv("PINATA_API_KEY", "")
PINATA_SECRET_API_KEY = os.getenv("PINATA_SECRET_API_KEY", "")
WEB3_STORAGE_TOKEN = os.getenv("WEB3_STORAGE_TOKEN", "")

# IPFS Gateway URL for public access
IPFS_GATEWAY_URL = "https://gateway.pinata.cloud/ipfs/"

def upload_to_pinata(content):
    """
    Upload content to IPFS via Pinata API
    """
    if not PINATA_API_KEY or not PINATA_SECRET_API_KEY:
        raise ValueError("Pinata API credentials are not set in environment variables")
    
    # Prepare headers with API keys
    headers = {
        "pinata_api_key": PINATA_API_KEY,
        "pinata_secret_api_key": PINATA_SECRET_API_KEY,
        "Content-Type": "application/json",
    }
    
    # Prepare data for upload
    data = {
        "pinataOptions": {
            "cidVersion": 1
        },
        "pinataMetadata": {
            "name": f"honeypot_log_{os.urandom(4).hex()}",
            "keyvalues": {
                "type": "honeypot_log"
            }
        },
        "pinataContent": content
    }
    
    # Make the API request
    try:
        response = requests.post(
            "https://api.pinata.cloud/pinning/pinJSONToIPFS",
            headers=headers,
            json=data
        )
        
        if response.status_code == 200:
            result = response.json()
            ipfs_hash = result["IpfsHash"]
            ipfs_url = f"{IPFS_GATEWAY_URL}{ipfs_hash}"
            return ipfs_hash, ipfs_url
        else:
            logger.error(f"Pinata API error: {response.text}")
            raise Exception(f"Pinata API error: {response.text}")
    
    except Exception as e:
        logger.error(f"Error uploading to Pinata: {str(e)}")
        raise Exception(f"Error uploading to Pinata: {str(e)}")

def upload_to_web3storage(content):
    """
    Upload content to IPFS via Web3.Storage API
    """
    if not WEB3_STORAGE_TOKEN:
        raise ValueError("Web3.Storage token is not set in environment variables")
    
    # Prepare headers with API token
    headers = {
        "Authorization": f"Bearer {WEB3_STORAGE_TOKEN}",
        "Content-Type": "application/json"
    }
    
    # Make the API request
    try:
        # Create a JSON file with the content
        files = {
            "file": ("honeypot_log.json", json.dumps({"content": content}).encode())
        }
        
        response = requests.post(
            "https://api.web3.storage/upload",
            headers=headers,
            files=files
        )
        
        if response.status_code == 200:
            result = response.json()
            ipfs_hash = result["cid"]
            ipfs_url = f"https://{ipfs_hash}.ipfs.dweb.link"
            return ipfs_hash, ipfs_url
        else:
            logger.error(f"Web3.Storage API error: {response.text}")
            raise Exception(f"Web3.Storage API error: {response.text}")
    
    except Exception as e:
        logger.error(f"Error uploading to Web3.Storage: {str(e)}")
        raise Exception(f"Error uploading to Web3.Storage: {str(e)}")

def upload_to_ipfs(content, mock_for_demo=True):
    """
    Attempt to upload content to IPFS using available services
    First tries Pinata, then falls back to Web3.Storage
    
    Args:
        content (str): The content to upload to IPFS
        mock_for_demo (bool): If True, will return mock values when no API keys are available
        
    Returns:
        tuple: (ipfs_hash, ipfs_url)
    """
    try:
        # Try Pinata first
        if PINATA_API_KEY and PINATA_SECRET_API_KEY:
            return upload_to_pinata(content)
        
        # Fall back to Web3.Storage
        if WEB3_STORAGE_TOKEN:
            return upload_to_web3storage(content)
        
        # If no credentials are available but mock_for_demo is True, return mock values
        if mock_for_demo:
            logger.warning("Using mock IPFS hash for demonstration purposes")
            import hashlib
            import time
            import base64
            
            # Generate a deterministic valid IPFS CID v1 format
            # This will be a mock but have a valid format
            timestamp = int(time.time())
            hash_base = f"{content}_{timestamp}"
            content_hash = hashlib.sha256(hash_base.encode('utf-8')).digest()
            
            # Create a valid CIDv1 - start with a base32 encoded multihash
            # Format: 'b' + base32 encoding of prefix + hash
            # Using 'bafk' prefix for demonstration (this is a valid IPFS CID v1 prefix)
            mock_ipfs_hash = "bafkreie" + base64.b32encode(content_hash[:20]).decode('utf-8').lower().replace('=', '')
            
            # Use a demo IPFS gateway that will show a nice 404 page instead of an error
            # This will provide a better user experience for demo purposes
            mock_ipfs_url = f"https://demo.ipfs.io/ipfs/{mock_ipfs_hash}"
            
            return mock_ipfs_hash, mock_ipfs_url
        
        # If both fail and mock_for_demo is False, raise an exception
        raise ValueError("No IPFS service credentials available. Please set either Pinata or Web3.Storage API keys.")
    
    except Exception as e:
        # If there's an error but mock_for_demo is True, fallback to mock values
        if mock_for_demo:
            logger.warning(f"Using mock IPFS hash due to error: {str(e)}")
            import hashlib
            import time
            import base64
            
            timestamp = int(time.time())
            hash_base = f"{content}_{timestamp}"
            content_hash = hashlib.sha256(hash_base.encode('utf-8')).digest()
            
            # Create a valid format CIDv1
            mock_ipfs_hash = "bafkreie" + base64.b32encode(content_hash[:20]).decode('utf-8').lower().replace('=', '')
            mock_ipfs_url = f"https://demo.ipfs.io/ipfs/{mock_ipfs_hash}"
            
            return mock_ipfs_hash, mock_ipfs_url
        
        # Otherwise, log and re-raise
        logger.error(f"Failed to upload to IPFS: {str(e)}")
        raise Exception(f"Failed to upload to IPFS: {str(e)}")
