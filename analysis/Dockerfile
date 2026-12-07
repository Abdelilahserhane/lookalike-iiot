# Analysis image (iiot/analyse-ml:public): supervised and anomaly-based IDS, process baseline,
# write allowlist, confirmatory evaluation and false-alarm drift. Same base image and pinned
# library versions as the image used to train and freeze the models, so that the published
# frozen models load and score identically.
#
# Build (from the repository root):
#   bash scripts/build-image-analysis.sh
# which runs
#   docker build --label org.opencontainers.image.revision=$(git rev-parse HEAD) \
#                -t iiot/analyse-ml:public analysis
# scripts/evaluate.sh and scripts/false-alarm-drift.sh check that the image label matches the
# commit of the working copy.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=1 MPLCONFIGDIR=/tmp \
    JOBLIB_TEMP_FOLDER=/tmp PYTHONPATH=/opt/analysis RC1_FREEZE_CODE=/opt/analysis
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 procps \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir pandas==2.2.3 numpy==2.1.3 scipy==1.14.1 scikit-learn==1.5.2 \
      xgboost==2.1.3 lightgbm==4.5.0 imbalanced-learn==0.12.4 matplotlib==3.9.2 \
 && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin analyst
COPY *.py collection_names.json /opt/analysis/
COPY tests/ /opt/analysis/tests/
USER analyst
WORKDIR /opt/analysis
ENTRYPOINT ["python"]
CMD ["-m", "unittest", "discover", "-s", "/opt/analysis/tests", "-p", "test_*.py"]
