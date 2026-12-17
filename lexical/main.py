
import requests
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "gemma4:e4b"

TEMPERATURE = 0
NUM_PREDICT = 256
TIMEOUT = 600


PROMPT = """Ты — система автоматической коррекции
русскоязычных текстов в области IT и информационной безопасности.

Исправь ошибки в предоставленном предложении.

Правила:
1. Исправляй только явные орфографические и символьные ошибки:
   опечатки, пропуски, дублирование и перестановку символов,
   лишние или отсутствующие пробелы.
2. Исправляй неправильное написание технических терминов,
   если правильный вариант однозначно определяется контекстом.
3. Исправляй неуместный жаргон, если он явно используется
   вместо общеупотребительного или технически корректного слова.
4. Сохраняй корректные технические термины, названия
   технологий, протоколов, инструментов и аббревиатуры.
5. Не изменяй смысл предложения.
6. Не переписывай предложение ради улучшения стиля.
7. Не исправляй грамматически корректные конструкции,
   даже если считаешь другие формулировки более удачными.
8. Не заменяй слова синонимами.
9. Не добавляй, не удаляй и не переставляй слова,
   если это не требуется для исправления явной ошибки.
10. Не меняй правильные грамматические формы и падежи.
11. Если предложение правильное, верни его без изменений.

Главный принцип: минимальное вмешательство.
Изменяй только те символы и слова, в которых есть явная ошибка.
Сохраняй исходную формулировку и структуру предложения.

Верни только исправленное предложение.
Не добавляй пояснений и кавычек.

Текст:
{text}"""


app = FastAPI(
    title="Gemma Text Corrector",
    version="1.0.0"
)


class CheckRequest(BaseModel):
    text: str = Field(min_length=1)


class CheckResponse(BaseModel):
    text: str


def correct_text(text: str) -> str:
    print(f"[REQUEST] Получен текст: {len(text)} символов", flush=True)
    print(f"[OLLAMA] Отправляем запрос модели {MODEL}...", flush=True)

    start = time.perf_counter()

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "messages": [
                {
                    "role": "user",
                    "content": PROMPT.format(text=text)
                }
            ],
            "stream": False,
            "think": False,
            "options": {
                "temperature": TEMPERATURE,
                "num_predict": NUM_PREDICT
            }
        },
        timeout=TIMEOUT
    )

    print(f"[OLLAMA] HTTP {response.status_code}", flush=True)
    response.raise_for_status()

    data = response.json()
    result = data["message"]["content"].strip()

    elapsed = time.perf_counter() - start

    print(f"[OLLAMA] Ответ получен за {elapsed:.2f} сек.", flush=True)
    print(f"[OLLAMA] Результат: {result}", flush=True)

    if not result:
        raise ValueError("Модель вернула пустой ответ")

    return result


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model": MODEL
    }


@app.post("/check", response_model=CheckResponse)
def check(request: CheckRequest):
    try:
        corrected = correct_text(request.text)

        return CheckResponse(
            text=corrected
        )

    except requests.Timeout:
        raise HTTPException(
            status_code=504,
            detail="Превышено время ожидания ответа Ollama"
        )

    except requests.RequestException as error:
        raise HTTPException(
            status_code=502,
            detail=f"Ошибка обращения к Ollama: {error}"
        )

    except (KeyError, ValueError) as error:
        raise HTTPException(
            status_code=502,
            detail=f"Ошибка ответа модели: {error}"
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8091)
