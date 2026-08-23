import os
import sqlite3
from fastapi import FastAPI, Response, Cookie, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr
from typing import Optional
import uvicorn
import bcrypt  # <-- НОВОЕ

app = FastAPI()

# --- Конфигурация ---
# Определяем имя файла БД
if os.path.exists("/data"):
    DB_NAME = "/data/notes.db"
else:
    DB_NAME = "notes.db"

# --- Функция инициализации БД ---
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL   -- Теперь храним хеш, а не пароль
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT,
            category TEXT DEFAULT 'Разное',
            user_id INTEGER DEFAULT 0
        )
    """)
    try:
        cursor.execute("ALTER TABLE notes ADD COLUMN user_id INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    conn.close()

init_db()

# --- СХЕМЫ Pydantic ---
class UserAuth(BaseModel):
    email: EmailStr  # валидация email
    password: str

class NoteCreate(BaseModel):
    title: str
    content: str
    category: str

# --- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ---

def get_user_id_from_cookie(session_email: Optional[str]) -> int:
    if not session_email:
        raise HTTPException(status_code=401, detail="Не авторизован")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE email = ?", (session_email,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Пользователь не найден")
    return row[0]

# Хеширование пароля
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

# Проверка пароля
def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

# --- МАРШРУТЫ ---

@app.get("/", response_class=HTMLResponse)
async def read_root():
    with open("index.html", "r", encoding="utf-8") as file:
        return file.read()

# 1. Регистрация с хешированием
@app.post("/api/register")
async def register(user: UserAuth):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    try:
        password_hash = hash_password(user.password)
        cursor.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", 
                       (user.email, password_hash))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Этот Email уже зарегистрирован!")
    conn.close()
    return {"status": "success", "message": "Регистрация успешна!"}

# 2. Вход — проверяем хеш
@app.post("/api/login")
async def login(user: UserAuth, response: Response):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, password_hash FROM users WHERE email = ?", (user.email,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=400, detail="Неверный Email или пароль")
    user_id, hashed = row
    if not verify_password(user.password, hashed):
        raise HTTPException(status_code=400, detail="Неверный Email или пароль")
    # Устанавливаем куку с email (для простоты). В идеале — подписывать её.
    response.set_cookie(key="session_email", value=user.email, max_age=3600, path="/")
    return {"status": "success", "email": user.email}

# 3. Выход
@app.post("/api/logout")
async def logout(response: Response):
    response.delete_cookie(key="session_email", path="/")
    return {"status": "success"}

# 4. Проверка сессии
@app.get("/api/me")
async def get_me(session_email: Optional[str] = Cookie(None)):
    if not session_email:
        return {"logged_in": False}
    return {"logged_in": True, "email": session_email}

# 5. Получить заметки (ИСПРАВЛЕНО!)
@app.get("/api/notes")
async def get_notes(session_email: Optional[str] = Cookie(None)):
    user_id = get_user_id_from_cookie(session_email)
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, content, category FROM notes WHERE user_id = ? ORDER BY id DESC", (user_id,))
    rows = cursor.fetchall()
    conn.close()
    # Правильно формируем список словарей
    return [{"id": r[0], "title": r[1], "content": r[2], "category": r[3]} for r in rows]

# 6. Создать заметку
@app.post("/api/notes")
async def create_note(note: NoteCreate, session_email: Optional[str] = Cookie(None)):
    user_id = get_user_id_from_cookie(session_email)
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO notes (title, content, category, user_id) VALUES (?, ?, ?, ?)",
                   (note.title, note.content, note.category, user_id))
    conn.commit()
    conn.close()
    return {"status": "success"}

# 7. Удалить заметку
@app.delete("/api/notes/{note_id}")
async def delete_note(note_id: int, session_email: Optional[str] = Cookie(None)):
    user_id = get_user_id_from_cookie(session_email)
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id))
    conn.commit()
    conn.close()
    return {"status": "success"}

if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)