import json
from datetime import datetime, timezone
from web.database.database import engine, GeneratedMachineTable
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
import logging

logging.basicConfig(level=logging.INFO)

params = {
    'machine_id': 'engine_lab_391f5297',
    'job_id': 'lab_391f5297',
    'user_id': 'user_ab3866e73da4',
    'cve_id': 'Local File Inclusion (LFI) vulnerability in a PHP web application',
    'difficulty': 'easy',
    'port': 40000,
    'access_url': 'http://engine_lab_391f5297.ctfwithai.com',
    'machine_dir': '/root/backend/genereated_machiens/lab_391f5297',
    'service_name': 'lfi',
    'flag_location': '/app/flag.txt',
    'flag_hash': '1bd161f08801f66f9387b68863df9e6bd9b1b9bc64a93b3755bb136a855fc4fb',
    'access_profile': json.loads('{"access_type": "network", "terminal_enabled": true, "vpn_enabled": true, "ssh_enabled": true, "ssh_user": "ctfuser", "ssh_password": "xTJYyjYgd7j8", "exposed_ports": [80, 22, 7681], "vpn_ip": null, "terminal_port": 50000}'),
    'status': 'ready', # CHANGED from 'skipped' to 'ready' because it's running
    'created_at': datetime(2026, 4, 17, 18, 41, 19, tzinfo=timezone.utc),
    'ready_at': datetime(2026, 4, 17, 18, 41, 19, tzinfo=timezone.utc),
    'deleted_at': None
}

def recover_machine():
    with Session(engine) as session:
        # Check if already exists
        existing = session.query(GeneratedMachineTable).filter_by(machine_id=params['machine_id']).first()
        if existing:
            logging.info(f"Machine {params['machine_id']} already exists in DB.")
            return

        new_machine = GeneratedMachineTable(**params)
        try:
            session.add(new_machine)
            session.commit()
            logging.info(f"✅ Successfully recovered and registered machine: {params['machine_id']}")
        except Exception as e:
            session.rollback()
            logging.error(f"Failed to insert machine: {e}")

if __name__ == "__main__":
    recover_machine()
