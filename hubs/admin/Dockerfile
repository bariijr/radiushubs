# Hubs admin UI: Python stdlib only, no packages installed.
FROM python@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535
WORKDIR /app
COPY hubsctl/ /app/hubsctl/
COPY admin/app.py admin/public.py admin/platform_pages.py admin/tenant_pages.py admin/browsing_pages.py admin/policy_pages.py /app/admin/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2)"
CMD ["python", "/app/admin/app.py"]
