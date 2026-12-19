/* tagsvar: the varargs forms that take named arguments before their tags
   (QueryInterfaceTags, ConfigureInterfaceTags, AddNetMonitorHookTags; they
   can only be called from C: VARARGS68K) against their TagList forms, on
   whatever bsdsocket.library is installed. The query is the one NetDock
   makes every second.

   Build (from the repository root):
     docker run --rm -v "$PWD":/w -w /w walkero/amigagccondocker:os4-gcc11 \
       ppc-amigaos-gcc -O2 -Wall -o testprogs/rstcp/c/tagsvar testprogs/rstcp/c/tagsvar.c
   Run: tagsvar [interface]   (default VIRTIONET) */

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/bsdsocket.h>
#include <libraries/bsdsocket.h>
#include <utility/hooks.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

struct Library *SocketBase;
struct SocketIFace *ISocket;

static LONG fails;

static void check(int ok, const char *what)
{
	printf("tagsvar: %-48s %s\n", what, ok ? "ok" : "FAIL");
	if (!ok)
		fails++;
}

static ULONG hook_entry(struct Hook *h, APTR obj, APTR msg)
{
	return (ULONG)MA_Continue;
}

int main(int argc, char **argv)
{
	STRPTR name = (STRPTR)(argc > 1 ? argv[1] : "VIRTIONET");
	LONG state_v = -1, state_l = -1, r_v, r_l;
	SBQUAD_T in_v, out_v, in_l, out_l;
	struct sockaddr_in addr_v, addr_l;
	LONG metric = -1, metric2 = -1, metric3 = -1;
	struct Hook hook;

	SocketBase = IExec->OpenLibrary("bsdsocket.library", 4);
	if (SocketBase == NULL) {
		printf("tagsvar: no bsdsocket.library\n");
		return 20;
	}
	ISocket = (struct SocketIFace *)IExec->GetInterface(SocketBase, "main", 1, NULL);
	if (ISocket == NULL) {
		IExec->CloseLibrary(SocketBase);
		return 20;
	}

	/* NetDock's query: state, bytes in, bytes out, address. */
	memset(&addr_v, 0, sizeof(addr_v));
	memset(&addr_l, 0, sizeof(addr_l));
	r_v = ISocket->QueryInterfaceTags(name,
		IFQ_State, &state_v,
		IFQ_GetBytesIn, &in_v,
		IFQ_GetBytesOut, &out_v,
		IFQ_Address, &addr_v,
		TAG_END);
	{
		struct TagItem tags[] = {
			{ IFQ_State, (ULONG)&state_l },
			{ IFQ_GetBytesIn, (ULONG)&in_l },
			{ IFQ_GetBytesOut, (ULONG)&out_l },
			{ IFQ_Address, (ULONG)&addr_l },
			{ TAG_END, 0 } };
		r_l = ISocket->QueryInterfaceTagList(name, tags);
	}
	printf("tagsvar: QueryInterfaceTags %ld state %ld in %lu out %lu addr %s\n",
		(long)r_v, (long)state_v, (unsigned long)in_v.sbq_Low, (unsigned long)out_v.sbq_Low,
		ISocket->Inet_NtoA(addr_v.sin_addr.s_addr));
	printf("tagsvar: QueryInterfaceTagList %ld state %ld in %lu out %lu addr %s\n",
		(long)r_l, (long)state_l, (unsigned long)in_l.sbq_Low, (unsigned long)out_l.sbq_Low,
		ISocket->Inet_NtoA(addr_l.sin_addr.s_addr));
	check(r_v == 0 && r_l == 0, "QueryInterfaceTags succeeds as the tag list");
	check(state_v == state_l && state_v == SM_Up, "QueryInterfaceTags IFQ_State");
	check(addr_v.sin_addr.s_addr == addr_l.sin_addr.s_addr && addr_v.sin_addr.s_addr != 0,
		"QueryInterfaceTags IFQ_Address");
	check(in_v.sbq_High == in_l.sbq_High && in_v.sbq_Low <= in_l.sbq_Low && in_v.sbq_Low != 0,
		"QueryInterfaceTags IFQ_GetBytesIn");

	/* ConfigureInterfaceTags: metric + 1, then back. */
	{
		struct TagItem q[] = { { IFQ_Metric, (ULONG)&metric }, { TAG_END, 0 } };
		ISocket->QueryInterfaceTagList(name, q);
		r_v = ISocket->ConfigureInterfaceTags(name, IFC_Metric, metric + 1, TAG_END);
		q[0].ti_Data = (ULONG)&metric2;
		ISocket->QueryInterfaceTagList(name, q);
		r_l = ISocket->ConfigureInterfaceTags(name, IFC_Metric, metric, TAG_END);
		q[0].ti_Data = (ULONG)&metric3;
		ISocket->QueryInterfaceTagList(name, q);
	}
	printf("tagsvar: ConfigureInterfaceTags %ld/%ld metric %ld -> %ld -> %ld\n",
		(long)r_v, (long)r_l, (long)metric, (long)metric2, (long)metric3);
	check(r_v == 0 && r_l == 0 && metric2 == metric + 1 && metric3 == metric,
		"ConfigureInterfaceTags IFC_Metric");

	/* AddNetMonitorHookTags: added and taken away again at once. */
	memset(&hook, 0, sizeof(hook));
	hook.h_Entry = (HOOKFUNC)hook_entry;
	r_v = ISocket->AddNetMonitorHookTags(MHT_Bind, &hook, TAG_END);
	if (r_v == 0)
		ISocket->RemoveNetMonitorHook(&hook);
	printf("tagsvar: AddNetMonitorHookTags %ld\n", (long)r_v);
	check(r_v == 0, "AddNetMonitorHookTags");

	printf("tagsvar: %s\n", fails == 0 ? "PASS" : "FAIL");
	IExec->DropInterface((struct Interface *)ISocket);
	IExec->CloseLibrary(SocketBase);
	return fails == 0 ? 0 : 10;
}
