MODULE_NAME = remote
C_CODE = main.c keys.c link.c pair.c carry.c serve.c show.c
ASM_CODE =
CLEAN =
ALL_TARGETS =

TLS = $(STAGING)/lib/libmbedtls.a $(STAGING)/lib/libmbedx509.a $(STAGING)/lib/libmbedcrypto.a

LDOPTS = $(STAGING)/lib/libge.a $(STAGING)/lib/libvfs.a $(STAGING)/lib/libudp.a $(STAGING)/lib/libauth.a $(TLS)
ALL_OBJS = $(LDOPTS)

include $(BUILD_HELPERS)/Makefile.user
