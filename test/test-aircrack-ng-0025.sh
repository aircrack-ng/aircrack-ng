#!/bin/sh

set -ef

# The passphrase is UTF-8 and has to be used byte by byte
echo "пароль1234" | "${abs_builddir}/../aircrack-ng${EXEEXT}" \
    ${AIRCRACK_NG_ARGS} \
    -e "non-ascii-psk" \
    -w - \
    -q "${abs_srcdir}/non-ascii-passphrase.cap" | \
        ${GREP} -F "KEY FOUND! [ пароль1234 ]"

exit 0

