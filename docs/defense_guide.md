# Шпаргалка для устной защиты (5–7 минут)

## План выступления по минутам

1. **Проблема и цель (1 мин):**
   - Тема связана с моей магистерской диссертацией по защите межсервисных взаимодействий в микросервисах.
   - Попарные правила («A может вызывать B») пропускают атаки *confused deputy* и скомпрометированных посредников, если каждый шаг по отдельности разрешён.
   - Полные цепочки (`ChainPolicy`) блокируют такие атаки, но после обновления сервисов разрешённые пути меняются. Прототип `PathPolicy` решает это: сужает политику автоматически для удалённых сервисов, новые маршруты обновлённых сервисов отправляет администратору (`pending_approval`), а необъяснённые — помечает как `suspicious`.
2. **Демонстрация прототипа и структуры кода (1.5 мин):**
   - Показать 4 модуля: `models.py`, `traces.py`, `policy.py`, `evaluate.py` (Неделя 1, коммит `c6f29e9`) + `updater.py` (Неделя 2).
   - Запустить вживую CLI:
     ```powershell
     python -m pathpolicy.evaluate --train data/traces_v1.json --test data/attacks.json
     ```
     Показать: `PairwisePolicy` = **60.0%** block rate (пропустил 2 атаки), `ChainPolicy` = **100.0%**.
3. **Эксперимент A vs B (1.5 мин):**
   - Показать `experiments/exp_a/prompt.md` (только текст задачи и интерфейс) vs `experiments/exp_b/prompt.md` (тот же текст + `models.py`, `policy.py`, `manifests_v1.yaml`, `test_dev.py`).
   - Подчеркнуть: одна модель (**Claude Opus 5.5 Medium**), два чистых чата, без доступа к файлам, только первый ответ, одинаковый baseline-коммит `c6f29e9`.
4. **Живой запуск тестов и результаты (1.5 мин):**
   - Запустить:
     ```powershell
     python -m pytest -v
     ```
     Показать **18/18 passed** (12 dev/AC + 6 eval).
   - Показать графики `docs/charts/metrics_comparison.png` и таблицу: у обоих **TPR = 100% (6/6), ND = 0, TDT = 3.0 min**.
5. **Выводы (0.5–1 мин):**
   - Отсутствие количественного прироста — валидный научный результат (ceiling effect при сильной модели и чёткой спецификации).
   - При этом выбран **Experiment B**, так как расширенный контекст дал более безопасный и согласованный код (`resulting_allowed`, runtime-проверки инвариантов, защита от пустого манифеста, единый стиль `@dataclass(frozen=True)`).

---

## Быстрые ответы на 7 контрольных вопросов преподавателя (стр. 10 PDF)

1. **How does Context Engineering differ from Prompt Engineering?**  
   *Prompt Engineering* фокусируется на формулировке самой инструкции (как задать вопрос). *Context Engineering* — это системный отбор, структурирование и подача релевантной информации о проекте (исходный код, интерфейсы, схемы данных, тесты, ограничения) в контекстное окно модели.
2. **Which elements of project context influence the quality of AI-generated code?**  
   Определения типов и интерфейсов (`models.py`, `policy.py`), реальные примеры форматов данных (`manifests_v1.yaml`), существующие тесты (`test_dev.py`), конвенции обработки ошибок и архитектурные ограничения.
3. **Why must acceptance criteria be defined before interacting with an AI assistant?**  
   Чтобы избежать *confirmation bias* (подгонки требований под то, что сгенерировал ИИ) и обеспечить объективную, независимую проверку корректности кода.
4. **Why must evaluation tests be withheld from the AI assistant?**  
   Чтобы предотвратить утечку данных (*data leakage*) и «подгонку под тест» (*overfitting / test memorization*): ИИ должен решать общую задачу, а не хардкодить ответы под конкретные ассерты.
5. **What are the independent, dependent, and controlled variables in this experiment?**  
   - **Independent:** конфигурация контекста (Minimal A vs Extended B).  
   - **Dependent:** TPR (%), ND (число уникальных дефектов), TDT (минуты).  
   - **Controlled:** модель ИИ (Claude Opus 5.5 Medium), baseline-коммит (`c6f29e9`), текст задачи `FR6`, 6 скрытых evaluation-тестов, правило «только первый ответ».
6. **Does increasing context amount guarantee improved code correctness?**  
   Нет — наш эксперимент это подтвердил (оба варианта дали 100% TPR). Избыточный или нерелевантный контекст может даже ухудшать качество («lost in the middle»), а при чёткой спецификации и сильной модели достигается эффект потолка.
7. **What factors influence the reproducibility of generative AI experiments?**  
   Недетерминированность сэмплирования (temperature, top-p), скрытые обновления версий модели у провайдера, системные промпты, различия в истории чата и порядок подачи файлов контекста.
