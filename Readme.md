[/classifier](/classifier/Readme.md) - классификатор на Golang. Отделяет обычный текст от программного кода и других сущностей.

[/lexical](/lexical) - FastAPI-сервис на Python, выполняющий коррекцию текста с помощью модели Gemma 4 E4B.


[/sage-fredt5](/sage-fredt5) - модель T5. В текущей сборке не используется.

**Необходимые требования для запуска**:

Python >= 3.8

Ollama

**Установка зависимостей:**

```
pip install -r requirements.txt
```

**Установка модели через Ollama:**

```
ollama pull gemma4:e4b
```

**Запуск:**

```
classifier\build+start.bat
python lexical\main.py
```

**Испольование:**

После запуска сервис доступен в браузере по адресу: [http://127.0.0.1:8080/](http://127.0.0.1:8080/)

**Примеры для тестирования:**

<a href=github advisory database>/github advisory database</a>- сводка отчетов с Github Advisory Database с Oct 01, 2026 21:29 GMT+5 по Sep 24, 2026, 21:38 GMT+5 - для тестирования системы на реалистичных данных

В <a href="/langs/">/langs</a> содержится блок из большого количества тестов для различных поддерживаемых языков. Тесты сгенерированы ИИ

В <a href="/static/examples with code.txt">/static/example.txt</a> содержатся сложные примеры смешанного кода
