"""Flask extension objects, created once and bound to the app in create_app()."""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect

db = SQLAlchemy()
csrf = CSRFProtect()
# Keyed on the TCP peer address (X-Forwarded-For is ignored on purpose).
limiter = Limiter(key_func=get_remote_address)
