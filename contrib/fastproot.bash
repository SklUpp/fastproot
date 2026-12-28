_fastproot() {
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    opts="-r --rootfs= -b --bind= -w --pwd= --cwd= -0 --root-id -i --change-id=
          -k --kernel-release= -L --link2symlink --no-link2symlink --umask= --clean-env
          --fake-proc-stat= --diag= --distro= --loader= --preload=
          --no-svc-patch --no-preload --no-android-compat
          --isolate-abstract-sockets --share-abstract-sockets
          --track-close --ephemeral --overlay= --upper= --diff --kill-on-exit --no-kill-on-exit
          --sysvipc --no-sysvipc --ashmem-memfd --shared-tmp --wx-so-fallback -p
          --probe --doctor --version -v --verbose -h --help"
    case $prev in
        -r|--rootfs|-w|--pwd|--cwd|--distro)
            COMPREPLY=( $(compgen -d -- "$cur") )
            return 0 ;;
        -b|--bind|--loader|--preload|--upper|--overlay)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0 ;;
        --fake-proc-stat)
            COMPREPLY=( $(compgen -W "on off" -- "$cur") )
            return 0 ;;
    esac
    if [[ $cur == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
    else
        COMPREPLY=( $(compgen -c -- "$cur") )
    fi
}
complete -F _fastproot fastproot
