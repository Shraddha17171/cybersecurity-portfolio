from flask import Flask
from app.extensions import db, login_manager, socketio
from app.auth.models import User
import os

def create_app():
    app = Flask(__name__, 
                template_folder='../templates',
                static_folder='../static')
                
    # Basic Config
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-key-cyber-123')
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///../database/vulnscan.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # Initialize Extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    socketio.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # Register Blueprints
    from app.auth.routes import auth_bp
    from app.dashboard.routes import dashboard_bp
    from app.scanner.routes import scanner_bp
    from app.api.routes import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(api_bp)

    return app
