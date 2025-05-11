import re
import os
import logging
import numpy as np
import pickle
from sklearn.tree import DecisionTreeClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import accuracy_score, confusion_matrix
from pathlib import Path

# Configure logging
logger = logging.getLogger(__name__)

class MLBaselineClassifier:
    """
    A machine learning baseline classifier for honeypot logs using Decision Tree
    """
    
    def __init__(self):
        """Initialize the ML classifier"""
        self.vectorizer = CountVectorizer(
            analyzer='word',
            token_pattern=r'\b\w+\b',
            ngram_range=(1, 2),  # Use unigrams and bigrams
            max_features=1000,    # Limit features to avoid overfitting
        )
        self.classifier = DecisionTreeClassifier(
            max_depth=10,         # Limit depth to avoid overfitting
            min_samples_split=2,
            min_samples_leaf=1
        )
        self.classes = []
        self.is_trained = False
        self.model_path = os.path.join(os.path.dirname(__file__), 'ml_model')
        Path(self.model_path).mkdir(exist_ok=True)
        
    def preprocess(self, log_content):
        """
        Preprocess log content for ML classification
        
        Args:
            log_content (str): The raw log content
            
        Returns:
            str: Preprocessed log content
        """
        # Convert to lowercase
        content = log_content.lower()
        
        # Replace IP addresses with a token
        content = re.sub(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 'IP_ADDRESS', content)
        
        # Replace dates with a token
        content = re.sub(r'\d{2}/\d{2}/\d{4}', 'DATE', content)
        content = re.sub(r'\d{4}-\d{2}-\d{2}', 'DATE', content)
        
        # Replace time stamps
        content = re.sub(r'\d{2}:\d{2}:\d{2}', 'TIME', content)
        
        # Replace specific port numbers
        content = re.sub(r'port \d+', 'PORT_NUM', content)
        
        return content
    
    def train(self, log_samples, labels):
        """
        Train the ML model with log samples and their corresponding labels
        
        Args:
            log_samples (list): List of log content strings
            labels (list): List of corresponding attack type labels
            
        Returns:
            bool: True if training was successful
        """
        try:
            # Preprocess all samples
            processed_samples = [self.preprocess(sample) for sample in log_samples]
            
            # Convert text data to feature vectors
            X = self.vectorizer.fit_transform(processed_samples)
            
            # Save the classes for later use
            self.classes = list(set(labels))
            
            # Train the classifier
            self.classifier.fit(X, labels)
            
            # Mark as trained
            self.is_trained = True
            
            # Save the trained model and vectorizer
            self._save_model()
            
            return True
        
        except Exception as e:
            logger.error(f"Error training ML model: {str(e)}")
            return False
    
    def classify(self, log_content):
        """
        Classify log content using the trained ML model
        
        Args:
            log_content (str): The log content to classify
            
        Returns:
            str: The predicted attack type or "Unknown Attack" if not determined
        """
        try:
            # Try to load the model if not already trained
            if not self.is_trained:
                self._load_model()
            
            # If still not trained, return unknown
            if not self.is_trained:
                return "Unknown Attack"
            
            # Preprocess the log content
            processed_content = self.preprocess(log_content)
            
            # Vectorize the log content
            features = self.vectorizer.transform([processed_content])
            
            # Make prediction
            prediction = self.classifier.predict(features)
            
            return prediction[0]
        
        except Exception as e:
            logger.error(f"Error in ML classification: {str(e)}")
            return "Classification Error"
    
    def evaluate(self, test_logs, test_labels):
        """
        Evaluate the ML model on test data
        
        Args:
            test_logs (list): List of log content strings for testing
            test_labels (list): List of corresponding true labels
            
        Returns:
            dict: Dictionary containing evaluation metrics
        """
        try:
            # Process test logs
            processed_logs = [self.preprocess(log) for log in test_logs]
            
            # Vectorize
            X_test = self.vectorizer.transform(processed_logs)
            
            # Make predictions
            predictions = self.classifier.predict(X_test)
            
            # Calculate accuracy
            accuracy = accuracy_score(test_labels, predictions)
            
            # Calculate confusion matrix
            conf_matrix = confusion_matrix(test_labels, predictions, labels=self.classes)
            
            # Calculate per-class metrics
            class_metrics = {}
            
            # If there are classes available
            if self.classes:
                for i, class_name in enumerate(self.classes):
                    # True positives, false negatives, false positives
                    tp = conf_matrix[i, i]
                    fn = np.sum(conf_matrix[i, :]) - tp
                    fp = np.sum(conf_matrix[:, i]) - tp
                    
                    # Precision and recall
                    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
                    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
                    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
                    
                    class_metrics[class_name] = {
                        'precision': precision,
                        'recall': recall,
                        'f1_score': f1
                    }
            
            return {
                'accuracy': accuracy,
                'confusion_matrix': conf_matrix,
                'class_metrics': class_metrics
            }
        
        except Exception as e:
            logger.error(f"Error evaluating ML model: {str(e)}")
            return {'accuracy': 0.0}
    
    def _save_model(self):
        """Save the trained model and vectorizer to disk"""
        try:
            # Save the vectorizer
            with open(os.path.join(self.model_path, 'vectorizer.pkl'), 'wb') as f:
                pickle.dump(self.vectorizer, f)
            
            # Save the classifier
            with open(os.path.join(self.model_path, 'classifier.pkl'), 'wb') as f:
                pickle.dump(self.classifier, f)
            
            # Save the classes
            with open(os.path.join(self.model_path, 'classes.pkl'), 'wb') as f:
                pickle.dump(self.classes, f)
                
            logger.info("ML model saved successfully")
        
        except Exception as e:
            logger.error(f"Error saving ML model: {str(e)}")
    
    def _load_model(self):
        """Load the trained model and vectorizer from disk"""
        try:
            # Check if all required files exist
            vectorizer_path = os.path.join(self.model_path, 'vectorizer.pkl')
            classifier_path = os.path.join(self.model_path, 'classifier.pkl')
            classes_path = os.path.join(self.model_path, 'classes.pkl')
            
            if not (os.path.exists(vectorizer_path) and 
                    os.path.exists(classifier_path) and
                    os.path.exists(classes_path)):
                logger.warning("ML model files not found, model needs training")
                return False
            
            # Load the vectorizer
            with open(vectorizer_path, 'rb') as f:
                self.vectorizer = pickle.load(f)
            
            # Load the classifier
            with open(classifier_path, 'rb') as f:
                self.classifier = pickle.load(f)
            
            # Load the classes
            with open(classes_path, 'rb') as f:
                self.classes = pickle.load(f)
            
            self.is_trained = True
            logger.info("ML model loaded successfully")
            return True
        
        except Exception as e:
            logger.error(f"Error loading ML model: {str(e)}")
            return False