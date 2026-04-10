FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY . /app
ENV HOST_BASE=http://host.docker.internal:18000
ENV PLC_BASE=http://host.docker.internal:18080
EXPOSE 18050
CMD ["python","-m","proxy.app","--host","0.0.0.0","--port","18050","--host-base","${HOST_BASE}","--plc-base","${PLC_BASE}"]

