# Extract -Werror* (excluding -Werror=declaration-after-statement) and
# companion -Wno-* / -w warning flags from Makefile CFLAGS in order.

werror_flags=
if [ -f "${builddir}/Makefile" ]; then
    makefile_cflags=$(sed -n 's/^CFLAGS[[:space:]]*=//p' "${builddir}/Makefile" | tr '\t' ' ')
    has_werror=
    for cflag in ${makefile_cflags}; do
        case "${cflag}" in
            -Werror=declaration-after-statement)
                ;;
            -Werror|-Werror=*)
                has_werror=1
                break
                ;;
        esac
    done
    if [ -n "${has_werror}" ]; then
        for cflag in ${makefile_cflags}; do
            case "${cflag}" in
                -Werror=declaration-after-statement)
                    ;;
                -Werror|-Werror=*|-Wno-*|-w)
                    werror_flags="${werror_flags:+${werror_flags} }${cflag}"
                    ;;
            esac
        done
    fi
fi
