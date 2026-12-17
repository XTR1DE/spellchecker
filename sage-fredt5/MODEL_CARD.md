# Sage FRED-T5 Distilled 95M — spellchecker для ИБ-текстов

Лучшая модель Stage 2 (E5) для исправления орфографии с сохранением
профессионального жаргона, транслитерации и технического стиля.

## Базовая модель

`ai-forever/sage-fredt5-distilled-95m` (локальная копия
`D:\ollama\models\sage-fredt5-distilled-95m`).

## Дообучение

- Данные: `data_v1.0` / `split_v1` (Stage 1), только train.
- Инициализация: `sage-fredt5-ib-balanced-v2`.
- E4: balanced mix (базовый train + synthetic typo + hard repeats),
  2 эпохи, lr 1e-5, batch 16, warmup 50.
- E5: FP-fix no-op mix (технические/jargon no-op), 1 эпоха, lr 5e-6.
- Выбор checkpoint: strict F1 на validation (case/punctuation-aware).
- Validation strict F1: **92.52%**, Precision 90.76%, Recall 94.35%,
  no-op FP 5/607 (0.82%), technical damage 0.
- Independent test strict F1: **95.82%**, Precision 93.99%, Recall 97.73%,
  Exact Match 99.10%, no-op FP 2/604 (0.33%), technical damage 0.

## Метрики на исходном `dataset.json` (7780 пар)

Оценка строгим `strict_eval` (регистр, пунктуация, кавычки, дефисы и
пробелы учитываются). ROUGE и Average time — в нотации `t5_test.py`.

| Метрика | Значение |
|---|---:|
| CER | 0.1188% |
| WER | 0.2274% |
| Exact Match | 97.2622% |
| Precision | 95.2331% |
| Recall | 88.0814% |
| F1 | **91.5177%** |
| ROUGE-1 | 99.7985% |
| ROUGE-2 | 99.6266% |
| ROUGE-L | 99.7985% |
| Average time | 0.0326 с/пример (32.57 мс) |

Для сравнения, t5_test-style F1 на `dataset.json`: 93.3333%,
P 97.3340%, R 89.6485%.

`dataset.json` содержит старые стилевые эталоны (101 строка, замена
жаргона) и спорные `бекапы`/`всё`; поэтому strict-метрики на нём ниже,
чем на очищенном `split_v1`. Модель сознательно сохраняет source-жаргон.

## Файлы

- `model.safetensors` — веса (SHA-256
  `93aa2330676e52ab4e67f53eb9ddf8bd10215d87690179557724b4c8d694dba5`)
- `config.json`, `generation_config.json`
- `tokenizer.json`, `tokenizer_config.json`
- `training_report.json`, `val_metrics.json`
- `dataset_metrics.json` — метрики на `dataset.json`

## Использование

```python
from transformers import AutoTokenizer, AutoModelForSeq2SeqLM

model_dir = r"D:\ollama\models\sage-fredt5-ib-spellcheck-v4"
tokenizer = AutoTokenizer.from_pretrained(model_dir)
model = AutoModelForSeq2SeqLM.from_pretrained(model_dir).eval()

inputs = tokenizer(["Проверка пути к файлу ..."], return_tensors="pt")
outputs = model.generate(**inputs, max_length=256, num_beams=1)
print(tokenizer.batch_decode(outputs, skip_special_tokens=True))
```

Генерация: greedy, `max_length=256`, `num_beams=1`.

## Ограничения

- Модель не выполняет литературную нормализацию, не меняет регистр
  акронимов, кавычки, дефисы и пунктуацию без необходимости.
- На сложных редких опечатках и морфологии возможны пропуски;
  остаточные FP — форматные нормализации базовой модели.
- Оценка на независимом `split_v1/test`: strict F1 95.82%.
