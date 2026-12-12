"""Public home page."""

from flask import Blueprint, render_template

from app.security.authz import public

bp = Blueprint("main", __name__)


@bp.get("/")
@public
def index():
    return render_template("index.html")
