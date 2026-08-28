# forge/web/api/routes/students.py
"""
Teacher student management endpoints.

- CSV upload to bulk-create individual student accounts
- List teacher's students
"""
import csv
import io
import uuid
import secrets
import string
from typing import Annotated

import bcrypt
from fastapi import APIRouter, HTTPException, Request, Depends, UploadFile, File
from web.api.dependencies import db
from web.api.config import logger
from web.api.routes.auth import require_roles

router = APIRouter(prefix="/api/staff/students", tags=["students"])


def _generate_password(length: int = 12) -> str:
    """Generate a random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def _generate_username(email: str, first_name: str, last_name: str) -> str:
    """Generate a username from email or name."""
    base = email.split('@')[0] if email else f"{first_name}{last_name}"
    base = base.lower().replace(' ', '_')[:20]
    suffix = uuid.uuid4().hex[:4]
    return f"{base}_{suffix}"


@router.post("/upload")
async def upload_students_csv(
    request: Request,
    current_user: Annotated[dict, Depends(require_roles("enterprise_staff"))],
    file: UploadFile = File(...),
):
    """
    Upload a CSV of students to create individual accounts.
    
    CSV format: email,first_name,last_name,password
    
    One-time operation per teacher. Admin can reset via settings.
    Returns created accounts.
    """
    teacher_id = current_user['user_id']
    
    # Check teacher settings
    settings = db.get_teacher_settings(teacher_id)
    if settings.get('csv_uploaded'):
        raise HTTPException(
            status_code=400,
            detail="CSV already uploaded. Contact your admin to reset or increase the student limit."
        )
    
    max_students = settings.get('max_students', 30)
    
    # Read and parse CSV
    if not file.filename.endswith('.csv'):
        raise HTTPException(status_code=400, detail="File must be a .csv file.")
    
    content = await file.read()
    try:
        text = content.decode('utf-8-sig')  # handle BOM
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded.")
    
    reader = csv.DictReader(io.StringIO(text))
    
    # Validate headers
    required_headers = {'email', 'first_name', 'password'}
    if not required_headers.issubset(set(reader.fieldnames or [])):
        raise HTTPException(
            status_code=400,
            detail="CSV must have 'email', 'first_name', and 'password' columns. Optional: 'last_name'."
        )
    
    rows = list(reader)
    if len(rows) == 0:
        raise HTTPException(status_code=400, detail="CSV is empty.")
    if len(rows) > max_students:
        raise HTTPException(
            status_code=400,
            detail=f"CSV has {len(rows)} rows but your limit is {max_students}. Contact admin to increase."
        )
    
    # Validate emails and check for duplicates
    seen_emails = set()
    for i, row in enumerate(rows):
        email = row.get('email', '').strip().lower()
        if not email or '@' not in email:
            raise HTTPException(
                status_code=400,
                detail=f"Row {i+2}: Invalid email '{row.get('email', '')}'."
            )
        if email in seen_emails:
            raise HTTPException(
                status_code=400,
                detail=f"Row {i+2}: Duplicate email '{email}'."
            )
        seen_emails.add(email)
        
        first_name = row.get('first_name', '').strip()
        if not first_name:
            raise HTTPException(
                status_code=400,
                detail=f"Row {i+2}: Missing first_name for '{email}'."
            )
            
        password = row.get('password', '').strip()
        if not password:
            raise HTTPException(
                status_code=400,
                detail=f"Row {i+2}: Missing password for '{email}'."
            )
        
        # Check if email already exists
        existing = db.get_user_by_email(email)
        if existing:
            raise HTTPException(
                status_code=400,
                detail=f"Row {i+2}: Email '{email}' already registered."
            )
    
    # Create accounts
    created_accounts = []
    student_ids = []
    
    for row in rows:
        email = row.get('email', '').strip().lower()
        first_name = row.get('first_name', '').strip()
        last_name = row.get('last_name', '').strip()
        full_name = f"{first_name} {last_name}".strip() or email.split('@')[0]
        
        password = row.get('password', '').strip()
        username = _generate_username(email, first_name, last_name)
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        
        # Hash password
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        
        try:
            user_data = {
                'user_id':   user_id,
                'username':  username,
                'email':     email,
                'password':  hashed,
                'full_name': full_name,
                'role':      'individual',
            }
            db.create_user(user_data)
            
            # Link to teacher
            db.create_teacher_student_link(teacher_id, user_id)
            
            student_ids.append(user_id)
            created_accounts.append({
                'user_id':   user_id,
                'username':  username,
                'email':     email,
                'full_name': full_name,
            })
        except Exception as e:
            logger.error(f"Failed to create student account for {email}: {e}")
            raise HTTPException(
                status_code=500,
                detail=f"Failed to create account for {email}: {str(e)}"
            )
    
    # Mark CSV as uploaded
    db.update_teacher_settings(teacher_id, {'csv_uploaded': True})
    
    logger.info(f"Teacher {teacher_id} uploaded {len(created_accounts)} students via CSV")
    return {
        "message": f"Successfully created {len(created_accounts)} student accounts.",
        "accounts": created_accounts,
        "total": len(created_accounts),
    }


@router.get("")
async def list_students(
    request: Request,
    current_user: Annotated[dict, Depends(require_roles("enterprise_staff"))],
):
    """List all students linked to the current teacher."""
    teacher_id = current_user['user_id']
    students = db.get_teacher_students(teacher_id)
    settings = db.get_teacher_settings(teacher_id)
    return {
        "students": students,
        "total": len(students),
        "csv_uploaded": settings.get('csv_uploaded', False),
        "max_students": settings.get('max_students', 30),
    }


@router.get("/{student_id}")
async def get_student(
    student_id: str,
    request: Request,
    current_user: Annotated[dict, Depends(require_roles("enterprise_staff"))],
):
    """Get a specific student's info (must be linked to the teacher)."""
    teacher_id = current_user['user_id']
    students = db.get_teacher_students(teacher_id)
    student = next((s for s in students if s['user_id'] == student_id), None)
    if not student:
        raise HTTPException(status_code=404, detail="Student not found or not linked to you.")
    return student
