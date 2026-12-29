#!/usr/bin/env bash
# Site administrator installs this root-owned with a fixed, reviewed playbook directory.
# Never pass arbitrary playbook paths or shell options from a browser.
set -euo pipefail
[[ $(id -u) == 0 && $# == 2 ]] || exit 2
case "$(hostname -s):$1" in
    covain-iris:G1) case_id=5 ;;
    covain-openvas:G2) case_id=6 ;;
    covain-wazuh:G3) case_id=7 ;;
    *) echo 'Host or group mismatch'; exit 3 ;;
esac
cd /opt/covain/approved
exec 9>"/run/covain-job-$case_id.lock"
flock -n 9 || exit 4
play="$1-case-$case_id.yml"
[[ -f $play && ! -L $play && $(stat -c %u:%a "$play") == 0:600 ]] || exit 5
args=(--check)
if [[ $2 == apply ]]; then
    approval="/run/covain-approve-$case_id"
    [[ -f $approval && ! -L $approval && $(stat -c %u:%a "$approval") == 0:600 ]] || exit 6
    age=$(( $(date +%s) - $(stat -c %Y "$approval") ))
    ((age>=0 && age<=600)) || { echo 'Approval expired'; exit 7; }
    rm -- "$approval"
    args=(-e change_authorized=true)
elif [[ $2 != check ]]; then exit 8
fi
exec /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    /opt/covain/ansible/bin/ansible-playbook -i localhost, "$play" "${args[@]}"
