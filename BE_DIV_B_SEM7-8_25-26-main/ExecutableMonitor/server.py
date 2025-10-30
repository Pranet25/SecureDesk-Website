import os
import json
import time
import threading
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import google.generativeai as genai
from dotenv import load_dotenv

# Import from local files
from extract_features import extract_file_features
from predict import predict_file

# Load environment variables
load_dotenv()

# Initialize FastAPI app
app = FastAPI(title="File Watcher API")

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global variables
WATCHED_DIR = os.path.expanduser("~/Downloads")  # Directory to monitor
analyzed_files = []  # Store analyzed files
observer = None  # Watchdog observer instance

class FileEventHandler(FileSystemEventHandler):
    def __init__(self):
        self.api_key = self.load_api_key()
        if self.api_key:
            genai.configure(api_key=self.api_key)
    
    def load_api_key(self):
        """Load API key from multiple sources"""
        # First try environment variable
        api_key = os.getenv("GEMINI_API_KEY")
        if api_key and api_key != "your_api_key_here":
            return api_key
        
        # Then try the frontend configuration file
        try:
            import json
            from pathlib import Path
            
            # Check user's AppData for the config
            if os.name == 'nt':  # Windows
                config_path = Path.home() / "AppData" / "Local" / "SecureGuard" / "gemini_config.json"
            else:
                config_path = Path.home() / ".config" / "SecureGuard" / "gemini_config.json"
            
            if config_path.exists():
                with open(config_path, 'r') as f:
                    config = json.load(f)
                    return config.get('api_key', '')
        except Exception as e:
            print(f"[DEBUG] Could not load API key from config: {e}")
        
        return None
        
    def on_created(self, event):
        if not event.is_directory:
            file_path = event.src_path
            print(f"[INFO] New file detected: {file_path}")
            
            # Add file to list with 'analyzing' status
            file_name = os.path.basename(file_path)
            file_info = {
                'name': file_name,
                'path': file_path,
                'type': 'analyzing',
                'details': None
            }
            
            # Add to analyzed files list - clients will poll for updates
            analyzed_files.append(file_info)
            
            # Start analysis in a separate thread to not block
            threading.Thread(target=self.analyze_file, args=(file_path, file_info)).start()
    
    def analyze_file(self, file_path, file_info):
        # Add a short delay to wait for the file to finish writing
        time.sleep(1.5)
        
        try:
            print(f"[DEBUG] Starting analysis for: {file_path}")
            
            # Check if file still exists
            if not os.path.exists(file_path):
                print(f"[ERROR] File no longer exists: {file_path}")
                file_info['type'] = 'error'
                file_info['details'] = {
                    'size': 'Unknown',
                    'ext': 'unknown', 
                    'mime': 'unknown',
                    'rule': 'File no longer exists',
                    'gemini': 'File was deleted before analysis could complete'
                }
                return
            # Extract features
            features = extract_file_features(file_path)
            if not features:
                print(f"[ERROR] Failed to extract features for {file_path}")
                file_info['type'] = 'error'
                file_info['details'] = {
                    'size': 'Unknown',
                    'ext': 'unknown',
                    'mime': 'unknown',
                    'rule': 'Feature extraction failed',
                    'gemini': 'Analysis failed - could not extract file features'
                }
                return
                
            # Intelligent safety check
            basic_safety = predict_file(file_path)
            
            # Set initial risk level based on intelligent analysis
            if basic_safety == "malicious":
                file_info['type'] = 'malicious'
            elif basic_safety == "suspicious":
                file_info['type'] = 'suspicious'
            else:
                file_info['type'] = 'safe'
            
            # Add file name to features for Gemini analysis
            file_name = os.path.basename(file_path)
            features['file_name'] = file_name
            
            # Prepare details for UI
            file_size = features.get('file_size', 0)
            file_info['details'] = {
                'size': f"{file_size / (1024 * 1024):.2f} MB" if file_size > 1024*1024 else f"{file_size / 1024:.2f} KB",
                'ext': features.get('extension', 'unknown'),
                'mime': features.get('mime_type', 'unknown'),
                'magic_type': features.get('magic_type', 'unknown'),
                'hash': features.get('sha256', 'unknown'),
                'entropy': str(features.get('entropy', 'unknown')),
                'is_executable': features.get('is_executable', False),
                'has_digital_signature': features.get('has_digital_signature', False),
                'suspicious_strings': features.get('suspicious_strings', []),
                'file_header': features.get('file_header', ''),
                'created_at': features.get('created_at', ''),
                'modified_at': features.get('modified_at', ''),
                'strings_count': features.get('strings_count', 0),
                'suspicious_count': features.get('suspicious_count', 0),
                'pe_sections': features.get('pe_sections', ''),
                'pe_timestamp': features.get('pe_timestamp', ''),
                'is_dll': features.get('is_dll', False),
                'rule': f"File is a {features.get('mime_type', 'unknown')} file. {basic_safety.capitalize()} based on initial checks.",
                'gemini': "Gemini AI analysis not available."
            }
            
            # Intelligent rule-based assessment
            rule_details = []
            risk_factors = 0
            
            # Check file type specific rules
            file_ext = features.get('extension', '').lower()
            mime_type = features.get('mime_type', '')
            
            # Image files - generally safe
            if file_ext in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.webp']:
                rule_details.append("Image file - generally safe.")
                if features.get('file_size', 0) > 50 * 1024 * 1024:  # 50MB
                    rule_details.append("Unusually large for an image file.")
                    risk_factors += 1
            
            # Document files - mostly safe
            elif file_ext in ['.pdf', '.doc', '.docx', '.txt', '.rtf']:
                rule_details.append("Document file - generally safe.")
            
            # Executable files - need careful analysis
            elif features.get('is_executable', False):
                rule_details.append("Executable file - requires analysis.")
                risk_factors += 1
                
                # Check for high entropy in executables
                if features.get('entropy', 0) > 7.5:
                    rule_details.append("High entropy may indicate packing or encryption.")
                    risk_factors += 1
                
                # Check for digital signature
                if not features.get('has_digital_signature', False):
                    rule_details.append("No digital signature found.")
                    risk_factors += 1
            
            # Check for suspicious strings
            suspicious_count = len(features.get('suspicious_strings', []))
            if suspicious_count > 0:
                rule_details.append(f"Found {suspicious_count} potentially suspicious strings.")
                if suspicious_count > 5:
                    risk_factors += 2
                else:
                    risk_factors += 1
            
            # Adjust risk level based on factors
            if risk_factors >= 3:
                file_info['type'] = 'suspicious'
            elif risk_factors >= 5:
                file_info['type'] = 'malicious'
            
            # Create comprehensive rule text
            if rule_details:
                file_info['details']['rule'] = " ".join(rule_details)
            else:
                file_info['details']['rule'] = f"File analysis completed. Classification: {basic_safety}."
            
            # Advanced analysis with Gemini if API key is available
            if self.api_key:
                print(f"[DEBUG] Starting Gemini analysis for {file_name}")
                gemini_analysis = self.analyze_with_gemini(features)
                if gemini_analysis:
                    print(f"[DEBUG] Gemini analysis completed for {file_name}")
                    file_info['details']['gemini'] = gemini_analysis
                    # Update risk level if Gemini found it suspicious
                    if "suspicious" in gemini_analysis.lower() or "malicious" in gemini_analysis.lower() or "high risk" in gemini_analysis.lower():
                        file_info['type'] = 'suspicious'
                else:
                    print(f"[DEBUG] Gemini analysis failed for {file_name}")
                    file_info['details']['gemini'] = "AI analysis failed. Please check your API key."
            else:
                print(f"[DEBUG] No API key available for Gemini analysis")
                file_info['details']['gemini'] = "Configure Gemini API key to enable AI analysis."
            
            # Update the file info in the global list
            # No broadcasting needed - clients will poll for updates
            
        except Exception as e:
            print(f"[ERROR] Analysis failed: {e}")
            file_info['type'] = 'error'
    
    def analyze_with_gemini(self, features):
        try:
            # Create a more focused prompt for better analysis
            file_name = features.get('file_name', 'unknown')
            file_size = features.get('file_size', 0)
            file_type = features.get('mime_type', 'unknown')
            entropy = features.get('entropy', 0)
            is_executable = features.get('is_executable', False)
            has_signature = features.get('has_digital_signature', False)
            suspicious_strings = features.get('suspicious_strings', [])
            
            prompt = f"""As a cybersecurity expert, analyze this file and provide a security assessment:

FILE INFORMATION:
- Name: {file_name}
- Size: {file_size} bytes
- Type: {file_type}
- Entropy: {entropy}
- Is Executable: {is_executable}
- Has Digital Signature: {has_signature}
- Suspicious Strings Found: {len(suspicious_strings)}

ANALYSIS GUIDELINES:
1. Images (jpg, png, gif, etc.) are generally safe unless extremely large or with suspicious names
2. Documents (pdf, doc, txt) are usually safe unless they contain macros or scripts
3. Executables (.exe, .dll, .msi) require careful analysis
4. High entropy (>7.0) in executables may indicate packing/encryption
5. Missing digital signatures in executables from unknown sources is concerning
6. Consider file size appropriateness for the file type

Please provide a concise analysis in this format:
VERDICT: [Safe/Suspicious/Malicious]
RISK LEVEL: [Low/Medium/High]
REASONING: [Brief explanation of your assessment]
RECOMMENDATION: [What the user should do]

Keep the response under 200 words and focus on practical security advice."""

            # Try different Gemini models
            supported_models = [
                'gemini-1.5-flash',
                'gemini-1.5-pro',
                'gemini-pro'
            ]

            for model_name in supported_models:
                try:
                    model = genai.GenerativeModel(model_name)
                    response = model.generate_content(prompt)
                    
                    if hasattr(response, 'text') and response.text:
                        return response.text.strip()
                    elif hasattr(response, 'candidates') and response.candidates:
                        if hasattr(response.candidates[0], 'content'):
                            content = response.candidates[0].content
                            if hasattr(content, 'parts') and content.parts:
                                return content.parts[0].text.strip()
                        
                except Exception as model_error:
                    print(f"[DEBUG] Model {model_name} failed: {model_error}")
                    continue

            return "Gemini AI analysis unavailable. Please check your API key configuration."
            
        except Exception as e:
            print(f"[ERROR] Gemini analysis failed: {e}")
            return f"AI analysis error: {str(e)}"
            
        except Exception as e:
            print(f"[ERROR] Gemini analysis failed: {e}")
            return None

# Routes
@app.get("/")
async def get_html():
    # Serve the UI directly as a static file (avoids encoding issues)
    return FileResponse("ui.html", media_type="text/html; charset=utf-8")

@app.get("/favicon.ico")
async def favicon():
    # No favicon provided; return empty response to avoid 404 noise
    return Response(status_code=204)

@app.get("/api/files")
async def get_files():
    return JSONResponse(content=analyzed_files)

@app.get("/api/status")
async def get_status():
    api_key = os.getenv("GEMINI_API_KEY")
    return JSONResponse(content={
        'monitoring': True,
        'watched_dir': WATCHED_DIR,
        'gemini_enabled': bool(api_key) and api_key != 'your_api_key_here',
        'file_count': len(analyzed_files)
    })

def start_monitoring():
    global observer
    if not os.path.isdir(WATCHED_DIR):
        try:
            os.makedirs(WATCHED_DIR, exist_ok=True)
        except Exception as e:
            print(f"[WARN] Could not ensure watched dir exists: {e}")

    if observer is None:
        obs = Observer()
        event_handler = FileEventHandler()
        obs.schedule(event_handler, WATCHED_DIR, recursive=True)
        obs.start()
        observer = obs
        print(f"Monitoring started on: {WATCHED_DIR}")

def stop_monitoring():
    global observer
    if observer is not None:
        observer.stop()
        observer.join()
        observer = None
        print("Monitoring stopped.")

@app.on_event("startup")
def on_startup():
    start_monitoring()

@app.on_event("shutdown")
def on_shutdown():
    stop_monitoring()

# Main entry point
def main():
    # FastAPI will handle watcher lifecycle via startup/shutdown events
    uvicorn.run(app, host="0.0.0.0", port=5000)

if __name__ == '__main__':
    main()