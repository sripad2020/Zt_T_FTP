import logging
import json
import logging.handlers
from pathlib import Path
from datetime import datetime


class StructuredJSONFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "funcName": record.funcName,
            "lineNo": record.lineno,
        }
        
        if hasattr(record, "peer_id"):
            log_entry["peer_id"] = record.peer_id
            
        if hasattr(record, "session_id"):
            log_entry["session_id"] = record.session_id

        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_entry)


class AuditEngine:
    """Records security-critical events."""
    
    def __init__(self, audit_log_path: str):
        self.audit_logger = logging.getLogger("ztsftp.audit")
        self.audit_logger.setLevel(logging.INFO)
        # Prevent propagation to the root logger to keep audit logs separate
        self.audit_logger.propagate = False 

        path = Path(audit_log_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=10*1024*1024, backupCount=5
        )
        handler.setFormatter(StructuredJSONFormatter())
        self.audit_logger.addHandler(handler)

    def log_event(self, event_type: str, details: dict, peer_id: str = None, session_id: str = None):
        """Logs a structured audit event."""
        event = {
            "audit_type": event_type,
            "details": details
        }
        
        extra = {}
        if peer_id:
            extra["peer_id"] = peer_id
        if session_id:
            extra["session_id"] = session_id
            
        self.audit_logger.info(json.dumps(event), extra=extra)


def setup_logging(log_dir: str, level=logging.INFO):
    """Sets up the general application logging."""
    path = Path(log_dir)
    path.mkdir(parents=True, exist_ok=True)
    
    app_log = path / "app.log"
    
    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    
    # File Handler (JSON)
    file_handler = logging.handlers.RotatingFileHandler(
        app_log, maxBytes=10*1024*1024, backupCount=5
    )
    file_handler.setFormatter(StructuredJSONFormatter())
    
    # Console Handler (Text)
    console_handler = logging.StreamHandler()
    console_formatter = logging.Formatter(
        '[%(asctime)s] %(levelname)s [%(name)s.%(funcName)s:%(lineno)d] %(message)s'
    )
    console_handler.setFormatter(console_formatter)
    
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)
    
    return root_logger
