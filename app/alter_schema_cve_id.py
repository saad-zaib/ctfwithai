from web.database.database import engine
from sqlalchemy import text

with engine.begin() as conn:
    conn.execute(text("ALTER TABLE generated_machines MODIFY cve_id VARCHAR(256) NOT NULL;"))
    print("Database altered successfully")

