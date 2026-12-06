// SentinelStack - Jenkins declarative pipeline (ALTERNATIVE orchestrator).
//
// GitHub Actions (.github/workflows/devsecops.yml) is the pipeline that is actually
// executed for this project. This Jenkinsfile mirrors the same nine security gates and
// the same policy-as-code promotion step so the SRS requirement "GitHub Actions and/or
// Jenkins" is covered; it has not been run against a Jenkins controller.
//
// Assumed controller setup: a node labelled `docker` with Docker, kubectl and python3;
// plugins: Pipeline, Docker Pipeline, Pipeline Utility Steps (readJSON), Timestamper.
// Every tool runs in a pinned container so the node needs no scanners installed; Python
// tools go into per-stage virtualenvs in the workspace (container users have no $HOME).

pipeline {
  agent { label 'docker' }

  options {
    timestamps()
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '20'))
    timeout(time: 45, unit: 'MINUTES')
  }

  environment {
    IMAGE = "sentinelstack:${env.GIT_COMMIT ?: env.BUILD_NUMBER}"
    PIP_DISABLE_PIP_VERSION_CHECK = '1'
  }

  stages {
    stage('Prepare') {
      steps { sh 'mkdir -p reports logs' }  // declarative pipelines check out the repo automatically
    }

    stage('Static gates') {
      parallel {
        stage('1 · Secret detection (Gitleaks)') {
          agent { docker { image 'zricethezav/gitleaks:v8.18.4'; args '--entrypoint='; reuseNode true } }
          steps {
            sh 'gitleaks detect --source . --config .gitleaks.toml --redact --report-format json --report-path reports/gitleaks.json'
          }
        }
        stage('2 · SAST (Bandit)') {
          agent { docker { image 'python:3.12-slim'; reuseNode true } }
          steps {
            sh '''
              python -m venv .ci-sast && .ci-sast/bin/pip install -q bandit==1.7.10
              .ci-sast/bin/bandit -r app -f json -o reports/bandit.json --severity-level medium
            '''
          }
        }
        stage('3 · Dependency scan (pip-audit)') {
          agent { docker { image 'python:3.12-slim'; reuseNode true } }
          steps {
            sh '''
              python -m venv .ci-sca && .ci-sca/bin/pip install -q pip-audit==2.7.3
              .ci-sca/bin/pip-audit -r requirements.txt -f json -o reports/pip-audit.json
            '''
          }
        }
        stage('4 · Unit & security tests') {
          agent { docker { image 'python:3.12-slim'; reuseNode true } }
          steps {
            sh '''
              python -m venv .ci-test && .ci-test/bin/pip install -q -r requirements-dev.txt
              .ci-test/bin/python -m pytest -q --junitxml=reports/junit.xml
            '''
          }
          post { always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' } }
        }
      }
    }

    stage('5 · Docker build, Trivy & SBOM') {
      steps {
        sh '''
          docker build -t "$IMAGE" .
          echo '{"status":"passed"}' > reports/docker.json
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$WORKSPACE/reports:/out" aquasec/trivy:0.55.2 \
            image --quiet --format json --output /out/trivy.json "$IMAGE"
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.55.2 \
            image --quiet --severity CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE"
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.14.0 \
            "docker:$IMAGE" -o cyclonedx-json > reports/sbom.cdx.json
        '''
      }
    }

    stage('6 · DAST (OWASP ZAP) + SQLMap') {
      environment { DAST_CONTAINER = "sentinelstack-dast-${env.BUILD_NUMBER}" }
      steps {
        sh '''
          export SEED_ADMIN_PASSWORD="Ci-$BUILD_NUMBER-$(openssl rand -hex 12)"  # throwaway, per build
          docker run -d --name "$DAST_CONTAINER" -p 8000:8000 -e SECRET_KEY="$(openssl rand -hex 32)" \
            -e DATABASE_URL=sqlite:////tmp/ci.db -e SEED_ADMIN_PASSWORD "$IMAGE"
          for i in $(seq 1 30); do curl -fs http://localhost:8000/healthz && break; sleep 2; done
          docker exec "$DAST_CONTAINER" python scripts/seed.py > /dev/null
          python3 -m venv .dast && .dast/bin/pip install -q sqlmap
          PATH="$PWD/.dast/bin:$PATH" BASE=http://localhost:8000 ZAP_DOCKER_ARGS="--network host" bash scripts/run_dast.sh
          # Same hard gate as CI: fail on HIGH ZAP findings or a confirmed SQL injection.
          python3 -c "import json,sys; s={x['key']:x for x in json.load(open('reports/summary.json'))['stages']}; sys.exit(1 if any(s.get(k,{}).get('status')=='failed' for k in ('zap','sqlmap')) else 0)"
        '''
      }
      post { always { sh 'docker rm -f "$DAST_CONTAINER" || true' } }
    }

    stage('7 · Promotion gates (policy-as-code)') {
      agent { docker { image 'python:3.12-slim'; reuseNode true } }
      steps {
        sh '''
          python -m venv .ci-gates && .ci-gates/bin/pip install -q PyYAML==6.0.4
          .ci-gates/bin/python scripts/summarize_reports.py
          .ci-gates/bin/python scripts/gate_check.py --env all --out reports/promotion.json
        '''
        script {
          def promotion = readJSON file: 'reports/promotion.json'
          env.GATE_DEV = decisionFor(promotion, 'dev')
          env.GATE_QA = decisionFor(promotion, 'qa')
          env.GATE_PREPROD = decisionFor(promotion, 'preprod')
          env.GATE_PROD = decisionFor(promotion, 'prod')
        }
      }
    }

    // A blocked environment (and everything after it) is skipped, not failed: the gate
    // stops the release without turning the security build itself red.
    stage('Promote → DEV') {
      when { expression { env.GATE_DEV != 'block' } }
      steps { promote('dev', env.GATE_DEV) }
    }
    stage('Promote → QA') {
      when { expression { env.GATE_DEV != 'block' && env.GATE_QA != 'block' } }
      steps { promote('qa', env.GATE_QA) }
    }
    stage('Promote → PRE-PROD') {
      when { expression { [env.GATE_DEV, env.GATE_QA, env.GATE_PREPROD].every { it != 'block' } } }
      steps { promote('preprod', env.GATE_PREPROD) }
    }
    stage('Promote → PROD') {
      when {
        beforeInput true
        expression { [env.GATE_DEV, env.GATE_QA, env.GATE_PREPROD, env.GATE_PROD].every { it != 'block' } }
      }
      input { message 'Release gates passed for PROD. Promote this build?'; ok 'Promote' }
      steps { promote('prod', env.GATE_PROD) }
    }
  }

  post {
    always {
      archiveArtifacts artifacts: 'reports/*.json, reports/*.xml, reports/*.log, reports/*.html', allowEmptyArchive: true
    }
  }
}

// Decision for one environment from reports/promotion.json; anything unexpected blocks.
def decisionFor(promotion, String key) {
  def entry = promotion.environments.find { it.key == key }
  return (entry && entry.decision in ['allow', 'warn', 'block']) ? entry.decision : 'block'
}

// No live cluster: render the Kustomize overlay and record the release decision.
def promote(String key, String decision) {
  sh "kubectl kustomize k8s/overlays/${key} > reports/manifests-${key}.yaml"
  if (decision == 'warn') {
    unstable(message: "${key.toUpperCase()} promoted with warnings - see reports/promotion.json")
  }
  echo "${key.toUpperCase()} release decision: ${decision} (policy/security-gates.yml)"
}
