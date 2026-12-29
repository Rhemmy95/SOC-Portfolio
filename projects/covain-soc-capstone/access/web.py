"""One Gunicorn worker behind an Nginx Unix socket. No public TCP bind."""
import logging
import os
from pathlib import Path
import re

from flask import Flask, abort, request
from .registry import Hold, LIVE, bind, read, require

def create_app(config=None, snapshot=None, transport=None):
    if config is None:
        config=read(Path(os.environ["CREDENTIALS_DIRECTORY"])/"web.json")
    origin=config["origin"]
    require(re.fullmatch(r"https://[a-z0-9.-]+:9447",origin),"invalid origin")
    app=Flask(__name__,static_folder=None)
    app.config["MAX_CONTENT_LENGTH"]=20*1024*1024
    app.logger.setLevel(logging.CRITICAL)
    if snapshot is None:
        snapshot=lambda:read(LIVE/"active.json")

    @app.before_request
    def authenticate():
        if request.host!=origin[8:]:
            abort(403)
        if request.method=="POST" and request.headers.get("Origin")!=origin:
            abort(403)
        try:
            request.member=bind(snapshot(),request.headers)
        except (OSError, ValueError, KeyError, TypeError, Hold):
            abort(403)

    @app.after_request
    def headers(res):
        res.headers["Cache-Control"]="no-store"
        res.headers["X-Content-Type-Options"]="nosniff"
        res.headers["Referrer-Policy"]="same-origin"
        return res

    if config["mode"]=="greenbone":
        from .greenbone_web import attach
    elif config["mode"]=="automation":
        from .portal import attach
    else:
        raise Hold("unsupported web service")
    attach(app,config,transport)
    return app
