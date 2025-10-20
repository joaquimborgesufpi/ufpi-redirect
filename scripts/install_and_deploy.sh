#!/usr/bin/env bash
set -euo pipefail

PROJECT_NAME="redirect"
REPO_URL="https://github.com/joaquimborgesufpi/redirect"
# Caminho absoluto para a raiz do projeto (um nível acima deste script)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR_LOCAL="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
	echo "Uso: $0 [--source local|github] [--branch main] [--port 80]"
	echo "  --source   Escolhe origem dos arquivos: local (padrão) ou github"
	echo "  --branch   Branch/tag ao clonar do GitHub (padrão: main)"
	echo "  --port     Porta desejada no host (padrão: 80, auto-fallback se ocupada)"
	echo "Exemplos:"
	echo "  sudo $0"
	echo "  sudo $0 --source github --branch main --port 8080"
}

SOURCE="local"
BRANCH="main"
PORT_ARG=""
while [[ $# -gt 0 ]]; do
	case "$1" in
		--source)
			SOURCE="$2"; shift 2;;
		--branch)
			BRANCH="$2"; shift 2;;
		--port)
			PORT_ARG="$2"; shift 2;;
		-h|--help)
			usage; exit 0;;
		*)
			echo "Parâmetro desconhecido: $1"; usage; exit 1;;
	esac
done

OS_ID="$(. /etc/os-release; echo ${ID})"
OS_LIKE="$(. /etc/os-release; echo ${ID_LIKE:-})"

get_host_ip() {
	ip route get 1.1.1.1 2>/dev/null | awk '/src/ {for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -n1
}

port_in_use() {
	local port="$1"
	ss -ltn 2>/dev/null | awk 'NR>1 {print $4}' | grep -E ":${port}$" >/dev/null 2>&1 || lsof -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1
}

find_free_port() {
	local start_port="$1"
	local max_tries=50
	local p="$start_port"
	for i in $(seq 1 "$max_tries"); do
		if ! port_in_use "$p"; then
			echo "$p"; return 0
		fi
		p=$((p+1))
	done
	return 1
}

install_docker_debian_like() {
	apt-get update -y
	apt-get install -y ca-certificates curl gnupg lsb-release git lsof iproute2
	install -m 0755 -d /etc/apt/keyrings
	curl -fsSL https://download.docker.com/linux/$(. /etc/os-release; echo $ID)/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
	chmod a+r /etc/apt/keyrings/docker.gpg
	echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/$(. /etc/os-release; echo $ID) $(lsb_release -cs) stable" > /etc/apt/sources.list.d/docker.list
	apt-get update -y
	apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
	systemctl enable --now docker
}

install_docker_rhel_like() {
	dnf -y install dnf-plugins-core curl git lsof iproute
	dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
	dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
	systemctl enable --now docker
}

ensure_compose_available() {
	if ! command -v docker-compose &>/dev/null; then
		if docker compose version &>/dev/null; then
			return 0
		fi
		curl -L "https://github.com/docker/compose/releases/download/2.29.7/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
		chmod +x /usr/local/bin/docker-compose
	fi
}

prepare_sources() {
    if [[ "$SOURCE" == "local" ]]; then
        >&2 echo "Usando fontes locais em: ${WORKDIR_LOCAL}"
        SRC_DIR="$WORKDIR_LOCAL"
    elif [[ "$SOURCE" == "github" ]]; then
		TMP_DIR="/tmp/${PROJECT_NAME}-deploy-$$"
		rm -rf "$TMP_DIR"
		mkdir -p "$TMP_DIR"
		>&2 echo "Clonando ${REPO_URL} (branch ${BRANCH}) em ${TMP_DIR}..."
		git clone --depth=1 --branch "$BRANCH" "$REPO_URL" "$TMP_DIR/$PROJECT_NAME"
		SRC_DIR="$TMP_DIR/$PROJECT_NAME"
	else
		>&2 echo "SOURCE inválido: $SOURCE"; exit 1
	fi
	# Retornar SOMENTE o caminho no stdout
	echo "$SRC_DIR"
}

main() {
	if ! command -v docker &>/dev/null; then
		if [[ "$OS_ID" =~ (debian|ubuntu) || "$OS_LIKE" =~ (debian|ubuntu) ]]; then
			install_docker_debian_like
		elif [[ "$OS_ID" =~ (rocky|almalinux|centos|rhel) || "$OS_LIKE" =~ (rhel|fedora|centos) ]]; then
			install_docker_rhel_like
		else
			echo "Distribuição não reconhecida automaticamente. Tentando instalador de conveniência..."
			curl -fsSL https://get.docker.com | sh
			systemctl enable --now docker
		fi
	else
		echo "Docker já instalado."
	fi

	ensure_compose_available

	SRC_DIR="$(prepare_sources)"
	cd "$SRC_DIR"

	HOST_IP="${HOST_IP:-$(get_host_ip)}"
	if [[ -z "${HOST_IP}" ]]; then
		echo "Não foi possível detectar o IP do host automaticamente. Informe via variável HOST_IP."
		exit 1
	fi

	DESIRED_PORT="${BIND_PORT:-${PORT_ARG:-80}}"
	FREE_PORT="$(find_free_port "$DESIRED_PORT" || true)"
	if [[ -z "$FREE_PORT" ]]; then
		echo "Não foi possível encontrar uma porta livre a partir de ${DESIRED_PORT}." >&2
		exit 1
	fi

	echo "Usando IP do host: ${HOST_IP}"
	echo "Porta selecionada: ${FREE_PORT} (porta desejada: ${DESIRED_PORT})"

	cat > .env <<EOF
BIND_IP=${HOST_IP}
BIND_PORT=${FREE_PORT}
EOF

	echo "Construindo imagem..."
	docker build -f docker/Dockerfile -t ufpi/redirect:latest .

	echo "Subindo stack..."
	docker compose up -d

	echo "Aguardando saúde..."
	ATTEMPTS=20
	while (( ATTEMPTS-- > 0 )); do
		if docker inspect --format='{{json .State.Health.Status}}' ufpi-redirect 2>/dev/null | grep -q healthy; then
			echo "Serviço saudável."
			break
		fi
		sleep 2
	done

	echo "Acesse: http://${HOST_IP}:${FREE_PORT}/"
}

main "$@"
