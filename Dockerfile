FROM docker.io/library/python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY probe.py /probe.py
USER 65532:65532
EXPOSE 8080
CMD ["python", "-u", "/probe.py"]
