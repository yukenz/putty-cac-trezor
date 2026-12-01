/*
 * Stand-in for cert_capi_tools.cc on toolchains without ATL. CAPI key
 * creation needs the MSVC Active Template Library; everything else in the
 * CAPI provider is in cert_capi.c and works without it.
 */


#include <windows.h>

#ifdef PUTTY_CAC

LPSTR cert_capi_create_key(const char *szAlgName, const char *sSubjectName, int bHardware)
{
	(void)szAlgName;
	(void)sSubjectName;
	(void)bHardware;
	return 0;
}

#endif /* PUTTY_CAC */
