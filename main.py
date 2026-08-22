from fastapi import FastAPI, Response, Cookie, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Optional
import sqlite3
import uvicorn

app = FastAPI()
import os

# Если сайт запущен на сервере Render, сохраняем в папку /data, если дома — просто в файл notes.db
if os.path.exists("/data"):
    DB_NAME = "/data/notes.db"
else:
    DB_NAME = "notes.db"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # 1. Создаем таблицу пользователей
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    # 2. Создаем или обновляем таблицу заметок (добавляем user_id)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT,
            category TEXT DEFAULT 'Разное',
            user_id INTEGER DEFAULT 0
        )
    """)
    # На случай перехода со старой базы: добавляем колонку user_id, если её не было
    try:
        cursor.execute("ALTER TABLE notes ADD COLUMN user_id INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
        
    conn.commit()
    conn.close()

init_db()

# --- СХЕМЫ ДАННЫХ ---
class UserAuth(BaseModel):
    email: str
    password: str

class NoteCreate(BaseModel):
    title: str
    content: str
    category: str


# --- ВСПОМОГАТЕЛЬНАЯ ФУНКЦИЯ ДЛЯ ПРОВЕРКИ СЕССИИ ---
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


# --- МАРШРУТЫ ---

@app.get("/", response_class=HTMLResponse)
async def read_root():
    with open("index.html", "r", encoding="utf-8") as file:
        return file.read()

# 1. API: Регистрация нового пользователя
@app.post("/api/register")
async def register(user: UserAuth):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    try:
        # В реальных проектах пароль шифруют, но для нашего обучения сохраняем напрямую
        cursor.execute("INSERT INTO users (email, password) VALUES (?, ?)", (user.email, user.password))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Этот Email уже зарегистрирован!")
    conn.close()
    return {"status": "success", "message": "Регистрация успешна!"}

# 2. API: Вход в систему (установка Куки)
@app.post("/api/login")
async def login(user: UserAuth, response: Response):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE email = ? AND password = ?", (user.email, user.password))
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=400, detail="Неверный Email или пароль")
    
    # Записываем сессию в защищенный куки браузера
    response.set_cookie(key="session_email", value=user.email, max_age=3600, path="/")
    return {"status": "success", "email": user.email}

# 3. API: Выход из системы (удаление Куки)
@app.post("/api/logout")
async def logout(response: Response):
    response.delete_cookie(key="session_email", path="/")
    return {"status": "success"}

# 4. API: Проверка текущей сессии при обновлении страницы
@app.get("/api/me")
async def get_me(session_email: Optional[str] = Cookie(None)):
    if not session_email:
        return {"logged_in": False}
    return {"logged_in": True, "email": session_email}

# 5. API: Получить заметки ТОЛЬКО текущего пользователя
@app.get("/api/notes")
async def get_notes(session_email: Optional[str] = Cookie(None)):
    user_id = get_user_id_from_cookie(session_email)
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, content, category FROM notes WHERE user_id = ? ORDER BY id DESC", (user_id,))
    rows = cursor.fetchall()
    conn.close()
    
    return [{"id": row, "title": row, "content": row, "category": row} for row in rows]

# 6. API: Создать заметку с привязкой к текущему пользователю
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

# 7. API: Удалить заметку (с проверкой владельца)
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
