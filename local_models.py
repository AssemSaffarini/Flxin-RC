"""Local SQLite database of Flxin RC (instance/rc_local.db): users and the event log."""
from datetime import datetime

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='viewer')   # 'admin' | 'operator' | 'viewer'
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=datetime.now)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def can_write(self):
        return self.role in ('admin', 'operator')


class MqttLogger(db.Model):
    """Loggers allowed to connect over MQTT (in database mode the `gateways` table has this role)."""
    __tablename__ = 'mqtt_loggers'
    gateway_id = db.Column(db.String(64), primary_key=True)
    name = db.Column(db.String(255))
    description = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.now)
    password_hash = db.Column(db.String(255))         # mosquitto format; empty = cannot connect
    password_set_at = db.Column(db.DateTime)


class EventLog(db.Model):
    __tablename__ = 'event_log'
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, default=datetime.now, index=True, nullable=False)
    level = db.Column(db.String(10), nullable=False, default='info')       # info | warning | error
    category = db.Column(db.String(20), nullable=False, default='system')  # system | database | logger | write | opc | auth
    gateway_id = db.Column(db.String(64), index=True)
    username = db.Column(db.String(80))
    message = db.Column(db.Text, nullable=False)

    def as_dict(self):
        return {'id': self.id, 'ts': self.ts.strftime('%Y-%m-%d %H:%M:%S'), 'level': self.level,
                'category': self.category, 'gateway_id': self.gateway_id, 'username': self.username,
                'message': self.message}
