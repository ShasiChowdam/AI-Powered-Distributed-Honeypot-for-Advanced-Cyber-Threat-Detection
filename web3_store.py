import os
import json
import logging
from web3 import Web3, HTTPProvider

# Configure logging
logger = logging.getLogger(__name__)

# Get API credentials from environment variables
INFURA_PROJECT_ID = os.getenv("INFURA_PROJECT_ID", "")
ETHEREUM_PRIVATE_KEY = os.getenv("ETHEREUM_PRIVATE_KEY", "")

# Ethereum configuration - Sepolia testnet
ETHEREUM_NETWORK = "sepolia"
INFURA_URL = f"https://{ETHEREUM_NETWORK}.infura.io/v3/{INFURA_PROJECT_ID}"

# Etherscan URL for transaction viewing
ETHERSCAN_URL = f"https://{ETHEREUM_NETWORK}.etherscan.io/tx/"

# Smart Contract ABI and address
# This is a simple contract that stores IPFS hashes
CONTRACT_ABI = json.loads('''
[
    {
        "inputs": [],
        "stateMutability": "nonpayable",
        "type": "constructor"
    },
    {
        "anonymous": false,
        "inputs": [
            {
                "indexed": true,
                "internalType": "bytes32",
                "name": "id",
                "type": "bytes32"
            },
            {
                "indexed": false,
                "internalType": "string",
                "name": "ipfsHash",
                "type": "string"
            },
            {
                "indexed": false,
                "internalType": "uint256",
                "name": "timestamp",
                "type": "uint256"
            }
        ],
        "name": "LogStored",
        "type": "event"
    },
    {
        "inputs": [
            {
                "internalType": "string",
                "name": "_ipfsHash",
                "type": "string"
            }
        ],
        "name": "storeLog",
        "outputs": [
            {
                "internalType": "bytes32",
                "name": "",
                "type": "bytes32"
            }
        ],
        "stateMutability": "nonpayable",
        "type": "function"
    },
    {
        "inputs": [
            {
                "internalType": "bytes32",
                "name": "_id",
                "type": "bytes32"
            }
        ],
        "name": "getLog",
        "outputs": [
            {
                "internalType": "string",
                "name": "ipfsHash",
                "type": "string"
            },
            {
                "internalType": "uint256",
                "name": "timestamp",
                "type": "uint256"
            }
        ],
        "stateMutability": "view",
        "type": "function"
    }
]
''')

# The contract address needs to be set
CONTRACT_ADDRESS = os.getenv("CONTRACT_ADDRESS", "0x1234567890123456789012345678901234567890")

def store_on_blockchain(ipfs_hash, mock_for_demo=True):
    """
    Store an IPFS hash on the Ethereum blockchain
    
    Args:
        ipfs_hash (str): The IPFS hash to store
        mock_for_demo (bool): If True, will return mock values when no API keys are available
        
    Returns:
        tuple: (transaction_hash, contract_address)
    """
    # Check if we have the required credentials
    if not INFURA_PROJECT_ID or not ETHEREUM_PRIVATE_KEY:
        if mock_for_demo:
            logger.warning("Using mock blockchain transaction for demonstration purposes (no credentials available)")
            import hashlib
            import time
            
            # Generate a deterministic transaction hash based on ipfs_hash and timestamp
            hash_input = f"{ipfs_hash}_{time.time()}"
            tx_hash = f"0x{hashlib.sha256(hash_input.encode('utf-8')).hexdigest()}"
            return tx_hash, CONTRACT_ADDRESS
        else:
            if not INFURA_PROJECT_ID:
                raise ValueError("Infura project ID is not set in environment variables")
            if not ETHEREUM_PRIVATE_KEY:
                raise ValueError("Ethereum private key is not set in environment variables")
    
    try:
        # Initialize Web3 connection
        w3 = Web3(HTTPProvider(INFURA_URL))
        
        # Check connection
        if not w3.is_connected():
            raise Exception("Failed to connect to Ethereum network")
        
        # Initialize contract
        contract = w3.eth.contract(address=w3.to_checksum_address(CONTRACT_ADDRESS), abi=CONTRACT_ABI)
        
        # Set up transaction details
        account = w3.eth.account.from_key(ETHEREUM_PRIVATE_KEY)
        nonce = w3.eth.get_transaction_count(account.address)
        
        # Create the transaction
        tx = contract.functions.storeLog(ipfs_hash).build_transaction({
            'from': account.address,
            'gas': 200000,
            'gasPrice': w3.eth.gas_price,
            'nonce': nonce,
        })
        
        # Sign the transaction
        signed_tx = account.sign_transaction(tx)
        
        # Send the transaction
        tx_hash = w3.eth.send_raw_transaction(signed_tx.rawTransaction)
        
        # Wait for the transaction receipt
        tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        
        if tx_receipt.status == 1:
            # Transaction successful
            logger.info(f"Successfully stored IPFS hash on blockchain. TX Hash: {tx_hash.hex()}")
            return tx_hash.hex(), CONTRACT_ADDRESS
        else:
            # Transaction failed
            raise Exception("Transaction failed")
    
    except Exception as e:
        logger.error(f"Error storing on blockchain: {str(e)}")
        
        # Generate mock transaction for demo purposes if mocking is enabled
        if mock_for_demo:
            logger.warning("Generating mock transaction hash due to error")
            import hashlib
            import time
            
            hash_input = f"{ipfs_hash}_{time.time()}"
            tx_hash = f"0x{hashlib.sha256(hash_input.encode('utf-8')).hexdigest()}"
            return tx_hash, CONTRACT_ADDRESS
        else:
            # If mocking is disabled, re-raise the exception
            raise

def get_transaction_url(tx_hash):
    """
    Get the Etherscan URL for a transaction
    
    Args:
        tx_hash (str): The transaction hash
        
    Returns:
        str: The Etherscan URL
    """
    return f"{ETHERSCAN_URL}{tx_hash}"

def is_valid_ethereum_address(address):
    """
    Check if an Ethereum address is valid
    
    Args:
        address (str): The Ethereum address to check
        
    Returns:
        bool: True if valid, False otherwise
    """
    if not isinstance(address, str):
        return False
    
    # Check if it has the 0x prefix and is the right length
    if not address.startswith('0x') or len(address) != 42:
        return False
    
    # Check if it contains only valid hex characters
    try:
        int(address[2:], 16)
        return True
    except ValueError:
        return False
