import "pe"

rule Demo_Common_Memory_API_Strings
{
    meta:
        purpose = "Educational triage cue, deliberately broad; not a malware verdict"
        promotion = "Not proposed for production deployment"
    strings:
        $api_alloc = "VirtualAlloc" ascii
        $api_protect = "VirtualProtect" ascii
        $api_thread = "CreateThread" ascii
        $api_write = "WriteProcessMemory" ascii
    condition:
        pe.is_pe and 2 of ($api_*)
}

rule Scoped_Filebeat_Build_Fingerprint
{
    meta:
        purpose = "Lab fingerprint for the separately pinned Filebeat artifact, not a trust/allow rule"
        scope = "One reviewed artifact; broader product coverage is untested"
    strings:
        $fb_path = "github.com/elastic/beats/v7/filebeat" ascii
        $fb_input = "input.filestream" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_AMD64 and all of ($fb_*)
}
