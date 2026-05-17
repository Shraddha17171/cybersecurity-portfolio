from app import create_app
from app.extensions import socketio, db
from app.auth.models import User
from werkzeug.security import generate_password_hash

app = create_app()

def seed_db():
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                email='admin@vulnscan.local',
                password_hash=generate_password_hash('admin123'),
                role='admin'
            )
            db.session.add(admin)
            db.session.commit()
            print("Database seeded with default admin user (admin/admin123)")

if __name__ == '__main__':
    seed_db()
    socketio.run(app, debug=True, port=5000)
