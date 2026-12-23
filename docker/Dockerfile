# Docker cold-start baseline for experiments/baselines.py: the same image function, outside a microVM.
FROM python:3.12-slim
RUN pip install --no-cache-dir pillow
WORKDIR /fn
COPY functions.py coldfn.py ./
ENTRYPOINT ["python3", "/fn/coldfn.py"]
