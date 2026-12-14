#!/bin/bash

HAYABUSA_URL="https://github.com/Yamato-Security/hayabusa/releases/download/v3.4.0/hayabusa-3.4.0-lin-x64-gnu.zip"
ANALYZE_MFT_URL="https://github.com/rowingdude/analyzeMFT.git"
PYTHON_REGISTRY_URL="https://github.com/williballenthin/python-registry.git"
FIREFOX_DECRYPT_URL="https://raw.githubusercontent.com/unode/firefox_decrypt/refs/heads/main/firefox_decrypt.py"
HINDSIGHT_URL="https://github.com/RyanDFIR/hindsight.git"
VENV_PATH="${PWD}/MaT_venv"
CUR_DIR="/root/SCRIPTS/MaT"

YELLOW='\033[1;33m'
GREEN='\033[1;32m'
NC='\033[0m' # No Color (reset)

check_distrib(){
    # Détection de la distribution et version
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        DISTRO=$ID         # "debian" ou "ubuntu"
        version_id=$VERSION_ID  # ex: "11", "22.04"
    else
        echo "Ce script d'installation ne supporte que Debian 11,12, 13 et Ubuntu." >&2
        exit 1
    fi
}
set -e
check_distrib

echo -e "${YELLOW}[*] Installation des paquets système requis...${NC}"
sudo apt-get update
sudo apt-get install -y \
    yara \
    python3 python3-pip \
    python3-dev \
    python3-venv \
    build-essential \
    libmagic1 \
    libssl-dev \
    libffi-dev \
    sleuthkit \
    python3-setuptools \
    python3-distutils-extra \
    libfuse2 \
    unzip \
    git \
    libewf-dev \
    libtsk-dev \
    libyaml-dev \
    lvm2 \
    dislocker

echo -e "${YELLOW}[*] Création du Python virtual env...${NC}"
python3 -m venv $VENV_PATH
source $VENV_PATH/bin/activate

echo -e "${YELLOW}[*] Installation des bibliothèques Python requises...${NC}"
pip3 install --upgrade pip

pip3 install \
    pandas \
    regipy \
    requests \
    pytsk3 \
    python-magic \
    tqdm \
    pyyaml \
    base58 \
    bech32 \
    setuptools \
    pyhindsight \
    git+https://github.com/cclgroupltd/ccl_chromium_reader.git\
    bitcoinaddress \
    mnemonic \
    tabulate \
    pycryptodome \
    safe-pysha3 \
    lxml \
    opentele \
    dpapick3 \
    termcolor

echo -e "${YELLOW}[*] Installation de python-registry...${NC}"
git clone https://github.com/williballenthin/python-registry.git /tmp/python-registry
cd /tmp/python-registry
python3 setup.py install
cd
rm -rf /tmp/python-registry

echo -e "${YELLOW} [*] Vérification des dépendances locales... ${NC}"
if [ ! -x "${CUR_DIR}/hayabusa/hayabusa" ]; then
    echo -e "${YELLOW} hayabusa est manquant ou incomplet dans le dossier courant ${NC}" >&2
    mkdir -p ${CUR_DIR}/hayabusa
    echo -e "${YELLOW}[*] Téléchargement de hayabusa...${NC}"
    cd ${CUR_DIR}/hayabusa
    wget "${HAYABUSA_URL}" -O hayabusa.zip
    unzip -o hayabusa.zip >/dev/null 2>&1
    rm hayabusa.zip
    HAYABUSA_BIN=$(ls hayabusa-*-lin-x64-gnu 2>/dev/null | head -1)
    mv "$HAYABUSA_BIN" hayabusa
    chmod +x ./hayabusa
    echo -e "${GREEN} [+] hayabusa a été mis en place.Pense à mettre à jour les règles SIGMA ${NC} !"
    cd ../
fi

if ! command -v analyzeMFT.py >/dev/null 2>&1; then
    echo -e "${YELLOW} [!] analyzeMFT.py n'est pas installé.${NC}" >&2
    echo -e "${YELLOW}[*] Téléchargement de analyzeMFT.py...${NC}"
    pip install analyzeMFT
    echo -e "${GREEN}[+] analyzeMFT.py a été installé avec succès !${NC}"
fi

if ! command -v regripper >/dev/null 2>&1; then
    echo -e "${YELLOW} [!] regripper n'est pas installé.${NC}" >&2

    # Détection de la distribution et version
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        distro=$ID         # "debian" ou "ubuntu"
        version_id=$VERSION_ID  # ex: "11", "22.04"
    else
        echo "Impossible de détecter le système." >&2
        exit 1
    fi

    # Construction de l'URL selon la distribution
    if [ "$distro" = "debian" ]; then
        REGRIPPER_URL="http://ftp.de.debian.org/debian/pool/main/r/regripper/regripper_3.0~git20221205.d588019+dfsg-1.1_all.deb"
    elif [ "$distro" = "ubuntu" ]; then
        REGRIPPER_URL="http://archive.ubuntu.com/ubuntu/pool/universe/r/regripper/regripper_3.0~git20221205.d588019+dfsg-1.1_all.deb"
    else
        echo "Distribution non supportée : $distro" >&2
        exit 1
    fi
        echo -e "${YELLOW}[*] Downloading regripper...${NC}"
        wget $REGRIPPER_URL -O regripper.deb
        ## installation d'une autre dépendance avant regripper
        apt install libparse-win32registry-perl
        dpkg -i regripper.deb
        echo -e "${GREEN}[+] regripper a été installé avec succès !${NC}"
fi

if [ ! -f "${CUR_DIR}/modules/firefox_decrypt.py" ]; then
    echo -e "${YELLOW} firefox_decrypt.py est manquant dans ${CUR_DIR}/modules/ ${NC}" >&2
    echo -e "${YELLOW}[*] Téléchargement de l'outil ${NC}"
    mkdir -p "${CUR_DIR}/modules"
    wget "${FIREFOX_DECRYPT_URL}" -O "${CUR_DIR}/modules/firefox_decrypt.py"

fi

if [ ! -f "${CUR_DIR}/modules/chromium_blob_decrypt.py" ]; then
    echo -e "${YELLOW} [!] chromium_blob_decrypt.py est manquant dans ${CUR_DIR}/modules/ — requis pour --dpapi-masterkey (déchiffrement DPAPI/App-Bound-Encryption des identifiants Chrome/Brave/Edge). Pas de téléchargement automatique : placer le script manuellement dans modules/. ${NC}" >&2
fi

if [ ! -d "${CUR_DIR}/hindsight" ]; then
    echo -e "${YELLOW} hindsight est manquant dans le dossier courant ${NC}" >&2
    mkdir -p "${CUR_DIR}/hindsight"
    cd ${CUR_DIR}/
    git clone ${HINDSIGHT_URL}
    echo -e "${YELLOW}[*] Téléchargement de hindsight...${NC}"
    echo -e "${GREEN} [+] hindisght a été mis en place ${NC} !"
    cd ../
fi



echo -e "${GREEN}[+] Installation terminée. ${NC}"

echo -e "Usage:

source $VENV_PATH/bin/activate
python3 MaT.py -f your_file.E01 -d /mnt/analysis_directory -t 6"
