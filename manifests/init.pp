# @summary Soundwave, the vulnerability transformer, and its cassettes.
#
# Soundwave pushes one merged set of findings into Puppet Enterprise's
# Vulnerability Remediation service. It never parses a scanner. Each cassette
# writes the scanner-neutral findings file (docs/findings-file.md) into
# $cassette_dir and Soundwave merges whatever is there, so a third scanner is
# another cassette rather than another integration.
#
# Two cassettes ship with it, each named for its scanner, and two more,
# **nessus** and **rapid7**, are experimental and off by default. The **openvas**
# cassette reads Greenbone over GMP, and is on by default. The **vuls** cassette
# reads the run the vuls module last recorded as complete, and is off by
# default. Each runs before the push, and one that fails leaves its previous
# file in place, so the push still goes and the cassette's staleness alert says
# how old that file is. Neither is given a platform to own: they may report the
# same host, package and CVE, and sorting out what overlaps is Soundwave's job
# rather than a convention either of them keeps.
#
# This was openvas_transformer until 2026-09-16. It keeps the same transformer
# ID, fqdn_uuid of the node's certname, so VR's history carries on unbroken.
#
# @param pe_token
#   PE authentication token with permission to push to the VRS service. Set
#   this or token_password, not both. A token given here sits in the catalogue
#   until someone replaces it by hand; token_password avoids both.
# @param token_password
#   Password of the PE user soundwave::rbac_user makes on the primary. Set, this
#   node mints its own token with rbac_token, renews it after
#   token_renew_after, and keeps it in token_file, which Soundwave reads at the
#   start of every run. Pass a Deferred such as node_encrypt::secret's: a
#   Sensitive class parameter is recorded in the catalogue in plaintext. Needs
#   conductor-rbac in the Puppetfile.
# @param token_login
#   That user's login.
# @param token_file
#   Where the token is kept, root only.
# @param token_lifetime
#   Lifetime of each token minted, in PE's units (`30d`, `12h`).
# @param token_renew_after
#   Age after which the token is replaced on the next Puppet run. Shorter than
#   token_lifetime, by more than the agent's run interval.
# @param token_server
#   Console host to mint the token from. Defaults to pe_host, the primary.
# @param token_port
#   Console port. Defaults to rbac_token's own, 4433.
# @param pe_host
#   PE primary to push to. Defaults to the Puppet server that compiled this
#   catalogue, so it only needs setting when that isn't the PE primary, or when
#   there is no server at all (`puppet apply`).
# @param gmp_password
#   Password for the GMP user used to read reports. Defaults to
#   `openvas::scan_observer_password`, so the read-only user the openvas module
#   creates is set once. Required when openvas_cassette is on, unused otherwise.
# @param gmp_username
#   GMP user used to read reports. Defaults to `openvas::scan_observer_user`,
#   and to admin when that isn't set.
# @param compose_file
#   Absolute path to the Greenbone docker compose file on this host.
# @param gmp_service
#   Compose service that provides gvm-cli with the gvmd socket mounted.
# @param gmp_socket_path
#   Path to the gvmd socket inside the gvm-tools container.
# @param scan_name
#   Optional task name to restrict which report is pulled. Empty means every task's latest.
# @param docker_cmd
#   Docker executable used to reach the compose stack.
# @param gmp_timeout
#   Seconds to wait for a GMP command before giving up.
# @param manage_python
#   Whether this module installs and manages Python.
# @param run_in_venv
#   Run the transformer inside a Python virtual environment.
# @param python_version
#   Pin a specific Python version instead of the OS default.
# @param sync_schedule
#   Systemd OnCalendar schedule for the cassettes and the push.
# @param cassette_dir
#   Where cassettes write their findings files and Soundwave reads them.
# @param cassette_group
#   Group owning the cassette directory, for a cassette that runs outside
#   Soundwave's own service as an unprivileged user. Both shipped cassettes
#   run inside it as root, so neither needs this.
# @param openvas_cassette
#   Run the openvas (Greenbone) cassette before each push.
# @param vuls_cassette
#   Run the vuls cassette before each push.
# @param vuls_results_dir
#   Where the vuls module keeps its runs.
# @param vuls_complete_file
#   The file the vuls module writes the last complete run's path into. The
#   cassette reads only that run, never the newest directory, which may be a
#   scan still in progress.
# @param vuls_config
#   The vuls module's config.toml, for the hosts it expected to scan.
# @param vuls_windows_config
#   The vuls module's windows.json, for the Windows hosts it expected.
# @param vuls_database
#   The Vuls database, whose age is the cassette's feed time.
# @param nessus_cassette
#   Run the nessus cassette before each push. Experimental: built against
#   Tenable's documented .nessus format and API, and not yet run against a real
#   scanner. It reads Nessus, Tenable Vulnerability Management and Tenable.sc
#   exports, all of which share that format. With nessus_url set it exports
#   each of nessus_scans over the API; without, it reads every .nessus file in
#   nessus_export_dir.
# @param nessus_url
#   Base URL of the Nessus scanner (`https://nessus.example.com:8834`) or of
#   Tenable Vulnerability Management (`https://cloud.tenable.com`). Unset reads
#   files from nessus_export_dir instead.
# @param nessus_access_key
#   API access key. Required with nessus_url.
# @param nessus_secret_key
#   API secret key. Required with nessus_url.
# @param nessus_scans
#   Names of the scans to export, each its latest completed run. Required with
#   nessus_url.
# @param nessus_ca_cert
#   CA bundle that signed the scanner's certificate. Nessus signs its own at
#   install, with its CA at `/opt/nessus/com/nessus/CA/cacert.pem` on the
#   scanner. Verification is never turned off, because the requests carry the
#   API keys.
# @param nessus_export_dir
#   Where .nessus files are read from when nessus_url is unset. Every file in
#   it is read on every run, so it should hold only the exports to push.
# @param ratchet_cassette
#   Run the ratchet cassette before each push. It reads Ratchet's Windows
#   answers (OS and .NET Framework builds against Microsoft's fixed builds),
#   which neither scanner here can see, over HTTPS with this node's Puppet
#   certificate. That certname has to be in ratchet::central's serve_clients.
# @param ratchet_url
#   Ratchet's serve URL, such as https://ratchet.example.com:10070. Required
#   when ratchet_cassette is on.
# @param rapid7_cassette
#   Run the rapid7 cassette before each push. Experimental: built against
#   Rapid7's documented XML Export 2.0 format and console API, and not yet run
#   against a real console. It reads InsightVM and Nexpose. With rapid7_url
#   set it generates rapid7_report over the API; without, it reads every .xml
#   file in rapid7_export_dir.
# @param rapid7_url
#   Base URL of the InsightVM or Nexpose security console
#   (`https://insightvm.example.com:3780`). Unset reads files from
#   rapid7_export_dir instead.
# @param rapid7_username
#   Console user that can generate and download rapid7_report.
# @param rapid7_password
#   That user's password.
# @param rapid7_report
#   Name of a report on the console in the XML Export 2.0 format, scoped to the
#   sites to push. The cassette generates it each run and reads the result.
# @param rapid7_ca_cert
#   CA bundle that signed the console's certificate.
# @param rapid7_timezone
#   The timezone set on rapid7_report, as an IANA name. XML Export 2.0 writes
#   times with no zone, so the cassette has to be told which one they are in,
#   or every host's scan time is wrong by the offset.
# @param rapid7_export_dir
#   Where XML Export 2.0 files are read from when rapid7_url is unset.
# @param export_timeout
#   Seconds the nessus and rapid7 cassettes wait for the scanner to prepare an
#   export before giving up.
# @param threat_intel
#   Mark every check with exploit data from CISA's Known Exploited
#   Vulnerabilities catalogue and FIRST's EPSS scores, joined on CVE, so every
#   scanner gets the same answer whether or not it reports either. `download`
#   fetches both files into threat_intel_dir on each run, and a failed download
#   keeps the previous file. `directory` reads whatever is copied into
#   threat_intel_dir, for a node with no internet access: CISA's
#   `known_exploited_vulnerabilities.json` and FIRST's
#   `epss_scores-current.csv.gz`, or that file unpacked as `.csv`. `off`, the
#   default, leaves checks as the scanners wrote them.
# @param threat_intel_dir
#   Where the two feed files live.
# @param threat_intel_in_vr
#   Lead each finding's summary in PE with what threat_intel found, for example
#   `Known exploited (CISA KEV). EPSS 0.91, 99.8th percentile.` PE's schema has
#   no field for either, so the summary is the only place it can show. It
#   changes text the console already displays, so it's off by default, and it
#   does nothing while threat_intel is `off` unless a scanner reports KEV itself.
# @param kev_url
#   Where `download` fetches the KEV catalogue from. Point it at an internal
#   mirror if there is one.
# @param epss_url
#   Where `download` fetches the EPSS scores from.
# @param msrc
#   Pick the one Microsoft KB that PE should match each Windows finding on,
#   from Microsoft's security update data (MSRC CVRF). PE marks a finding
#   patchable only when every KB it names is offered to the node, and a
#   scanner names every KB that fixes a CVE. Hotpatch KBs are dropped when a
#   normal update also fixes it, and the rest are followed forward to the
#   newest update that supersedes them for the host's product. `download`
#   keeps the newest msrc_months of monthly documents in msrc_dir and fetches a
#   month again when Microsoft revises it. `directory` reads the monthly JSON
#   documents copied into msrc_dir. `off`, the default, sends the KBs as scanned.
# @param msrc_dir
#   Where the monthly MSRC documents live.
# @param msrc_months
#   How many months of MSRC documents `download` keeps. A KB older than this
#   isn't followed forward. Each month is about 20 MB.
# @param msrc_url
#   The MSRC CVRF API that `download` reads its index and months from.
# @param findings_api_host
#   Host running a findings API, for the author's own consumer, whose API isn't
#   published. Unset disables the push, which is the default. Set, Soundwave
#   sends each cassette there unmerged as well as pushing to VR, including
#   while the transformer is still pending in PE. It authenticates with this
#   node's Puppet agent certificate.
# @param findings_api_port
#   Port for that API.
# @param correlate
#   Report what correlation would join, without joining anything. Findings from
#   every cassette are grouped by certname, CVE, subject and fix type, and the
#   counts plus a bounded sample go to the log and the metrics file. Nothing
#   downstream changes: VR still gets a row per finding and a findings API
#   still gets each cassette verbatim. Off by default, because the count is worth having
#   before the merge is.
# @param compose_findings
#   Act on correlation rather than only report it. Findings that
#   share a correlation group are composed into one record: VR gets one row per
#   weakness across both cassettes, carrying every check's CVEs, the highest
#   per-CVE score, and a sentence naming the checks it came from. A findings API
#   stays one cassette per push and gets sets composed within a cassette only, with
#   each member's own values in `contributors`. A set over 5 findings or 10 CVEs
#   is left alone and counted, so one wide advisory cannot chain unrelated
#   findings together. Off by default: it changes what the VR console shows.
#   The correlation_exceptions below apply here too.
# @param correlation_exceptions
#   Check-ID pairs that must never be correlated, as `a|b,c|d`. For pairs the
#   key provably cannot separate: the SSH protocol check and the OpenSSH
#   version check both report CVE-2023-48795 on port 22 with the same fix type,
#   and one is closed by upgrading a package while the other is closed by
#   disabling algorithms. Seeded from what the sample turns up.
# @param min_confidence
#   QoD floor applied when mapping the merged findings to VR. Cassettes record
#   every finding with its confidence; VR has nowhere to put one, so a
#   low-confidence finding there reads the same as a certain one. 70 is gvmd's
#   own default and keeps PE showing exactly what it showed before.
# @param host_map_file
#   JSON object mapping each scanned address to its Puppet certname. Hosts found
#   in it are sent to PE under their certname; anything else keeps the name gvmd
#   had and is recorded in the cassette's unmapped list. With the openvas
#   cassette on it defaults to the openvas module's `scan-hosts.json`, beside
#   `compose_file`.
# @param metrics_file
#   If set, each run writes a node_exporter textfile here: when it ran, whether
#   it worked, PE's HTTP status, whether VR has accepted the transformer, and
#   per cassette its age, findings, host states and what its filters dropped.
#   It's written while the transformer is still pending too. Point it into the
#   textfile collector's directory.
# @param post_body_filepath
#   If set, the JSON body of the PE request is written here for debugging.
# @param transformer_name
#   Display name registered with PE.
# @param transformer_description
#   Description registered with PE.
#
# @example Basic usage via Hiera
#   include soundwave
#
class soundwave (
  Optional[Sensitive[String[1]]] $pe_token = undef,
  Optional[Variant[Sensitive[String[1]], Deferred]] $token_password = undef,
  String[1] $token_login              = 'soundwave',
  Stdlib::Absolutepath $token_file    = '/opt/puppetlabs/soundwave/python/pe.token',
  String[1] $token_lifetime           = '30d',
  String[1] $token_renew_after        = '21d',
  Optional[Stdlib::Host] $token_server = undef,
  Optional[Stdlib::Port] $token_port  = undef,
  Optional[String[1]] $gmp_username   = undef,
  String[1] $compose_file             = '/opt/greenbone-community-container/compose.yaml',
  String[1] $gmp_service              = 'gvm-tools',
  String[1] $gmp_socket_path          = '/run/gvmd/gvmd.sock',
  Optional[String[1]] $scan_name                     = undef,
  String[1] $docker_cmd               = 'docker',
  Integer[1] $gmp_timeout             = 300,
  Boolean $manage_python              = true,
  Boolean $run_in_venv                = true,
  Optional[String[1]] $python_version                = undef,
  String[1] $sync_schedule            = 'daily',
  Stdlib::Absolutepath $cassette_dir  = '/var/lib/soundwave/cassettes',
  String[1] $cassette_group           = 'root',
  Boolean $openvas_cassette           = true,
  Boolean $vuls_cassette              = false,
  Stdlib::Absolutepath $vuls_results_dir    = '/var/lib/vuls/results',
  Stdlib::Absolutepath $vuls_complete_file  = '/var/lib/vuls/last-complete-run',
  Stdlib::Absolutepath $vuls_config         = '/etc/vuls/config.toml',
  Stdlib::Absolutepath $vuls_windows_config = '/etc/vuls/windows.json',
  Stdlib::Absolutepath $vuls_database       = '/var/lib/vuls/vuls.db',
  Boolean $nessus_cassette            = false,
  Optional[Stdlib::HTTPSUrl] $nessus_url               = undef,
  Optional[Sensitive[String[1]]] $nessus_access_key    = undef,
  Optional[Sensitive[String[1]]] $nessus_secret_key    = undef,
  Array[String[1]] $nessus_scans      = [],
  Optional[Stdlib::Absolutepath] $nessus_ca_cert       = undef,
  Stdlib::Absolutepath $nessus_export_dir   = '/var/lib/soundwave/exports/nessus',
  Boolean $ratchet_cassette           = false,
  Optional[Stdlib::HTTPSUrl] $ratchet_url              = undef,
  Boolean $rapid7_cassette            = false,
  Optional[Stdlib::HTTPSUrl] $rapid7_url               = undef,
  Optional[String[1]] $rapid7_username                 = undef,
  Optional[Sensitive[String[1]]] $rapid7_password      = undef,
  Optional[String[1]] $rapid7_report                   = undef,
  Optional[Stdlib::Absolutepath] $rapid7_ca_cert       = undef,
  String[1] $rapid7_timezone          = 'UTC',
  Stdlib::Absolutepath $rapid7_export_dir   = '/var/lib/soundwave/exports/rapid7',
  Integer[1] $export_timeout          = 1800,
  Integer[0, 100] $min_confidence     = 70,
  Boolean $correlate                  = false,
  Boolean $compose_findings           = false,
  Optional[String[1]] $correlation_exceptions        = undef,
  Enum['off', 'download', 'directory'] $threat_intel = 'off',
  Stdlib::Absolutepath $threat_intel_dir    = '/var/lib/soundwave/threat-intel',
  Boolean $threat_intel_in_vr         = false,
  Stdlib::HTTPUrl $kev_url            = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  Stdlib::HTTPUrl $epss_url           = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
  Enum['off', 'download', 'directory'] $msrc = 'off',
  Stdlib::Absolutepath $msrc_dir            = '/var/lib/soundwave/msrc',
  Integer[1] $msrc_months             = 12,
  Stdlib::HTTPUrl $msrc_url           = 'https://api.msrc.microsoft.com/cvrf/v3.0',
  Optional[Stdlib::Host] $findings_api_host          = undef,
  Stdlib::Port $findings_api_port     = 10051,
  Optional[Stdlib::Absolutepath] $post_body_filepath = undef,
  Optional[Stdlib::Absolutepath] $host_map_file      = undef,
  Optional[Stdlib::Absolutepath] $metrics_file       = undef,
  String[1] $transformer_name         = 'Soundwave',
  String[1] $transformer_description  = 'Soundwave: merged scanner findings',
  Optional[Stdlib::Host] $pe_host     = undef,
  Optional[Sensitive[String[1]]] $gmp_password = undef,
) {
  $_pe_host = pick_default($pe_host, $server_facts['servername'])
  if $_pe_host =~ Undef or $_pe_host == '' {
    fail('soundwave: no Puppet server compiled this catalogue, so set soundwave::pe_host to the PE primary')
  }
  if ($pe_token =~ Undef) == ($token_password =~ Undef) {
    fail('soundwave: set exactly one of soundwave::pe_token and soundwave::token_password')
  }
  if $token_password =~ NotUndef and !defined('rbac_token') {
    fail('soundwave: token_password needs the rbac_token type from conductor-rbac (git@github.com:albatrossflavour/conductor-rbac.git), so add it to the Puppetfile as rbac')
  }
  # The openvas module creates this read-only user, so it is set once, there.
  $_gmp_username = pick($gmp_username, lookup('openvas::scan_observer_user', Optional[String[1]], 'first', undef), 'admin')
  $_gmp_password = $gmp_password.lest || {
    lookup('openvas::scan_observer_password', Optional[Sensitive[String[1]]], 'first', undef)
  }
  if $openvas_cassette and $_gmp_password =~ Undef {
    fail('soundwave: the openvas cassette reads Greenbone over GMP, so set soundwave::gmp_password, or turn openvas_cassette off')
  }
  if $nessus_cassette and $nessus_url =~ NotUndef {
    if $nessus_access_key =~ Undef or $nessus_secret_key =~ Undef or $nessus_scans.empty {
      fail('soundwave: the nessus cassette exports over the API when nessus_url is set, so set nessus_access_key, nessus_secret_key and nessus_scans, or unset nessus_url to read files from nessus_export_dir')
    }
  }
  if $ratchet_cassette and $ratchet_url =~ Undef {
    fail('soundwave: the ratchet cassette reads Ratchet over HTTPS, so set ratchet_url')
  }
  if $rapid7_cassette and $rapid7_url =~ NotUndef {
    if $rapid7_username =~ Undef or $rapid7_password =~ Undef or $rapid7_report =~ Undef {
      fail('soundwave: the rapid7 cassette generates a report over the API when rapid7_url is set, so set rapid7_username, rapid7_password and rapid7_report, or unset rapid7_url to read files from rapid7_export_dir')
    }
  }
  # The openvas module writes this beside its compose file. Only the openvas
  # cassette has addresses to map.
  $_host_map_file = if $host_map_file =~ NotUndef or !$openvas_cassette {
    $host_map_file
  } else {
    "${dirname($compose_file)}/scan-hosts.json"
  }
  $install_path = '/opt/puppetlabs/soundwave'
  $gmp_config_file = "${install_path}/python/gvm-tools.conf"

  if $manage_python {
    if $python_version =~ Undef {
      if $facts['os']['family'] == 'RedHat' and $facts['os']['release']['major'] == '8' {
        $python_version_install_string = 'python39'
        $python_version_install = '3.9'
      } else {
        $python_version_install_string = '3'
        $python_version_install = 'system'
      }
    } else {
      $python_version_install_string = $python_version
      $python_version_install = 'system'
    }

    # EL8, EL9 and EL10 carry Python 3 and pip in their own repos, and
    # puppet-epel has no EL10 key, so EPEL would only break EL10.
    class { 'python':
      ensure              => 'present',
      manage_venv_package => true,
      venv                => 'present',
      version             => $python_version_install_string,
      use_epel            => false,
    }
  } else {
    $python_version_install = 'system'
  }

  # /opt/puppetlabs is provided by the agent install (and declared by the
  # puppet_agent module), so only manage our own subtree under it.
  file { [$install_path, "${install_path}/python"]:
    ensure => 'directory',
  }

  # recurse => true, not remote: purge only removes what recursion finds, and
  # remote recursion never looks at files that exist only on the node, so a
  # renamed or deleted script would stay behind. Python's bytecode caches are
  # the node's own and are left alone.
  file { "${install_path}/python/src":
    ensure  => directory,
    recurse => true,
    purge   => true,
    ignore  => ['__pycache__'],
    replace => true,
    source  => 'puppet:///modules/soundwave/python/src',
    require => File[$install_path],
  }

  file { "${install_path}/python/requirements.txt":
    source  => 'puppet:///modules/soundwave/python/requirements.txt',
    require => File["${install_path}/python/src"],
  }

  # Neither cassette owns the directory; a cassette run outside Soundwave's
  # service as another user is what cassette_group is for.
  file { ['/var/lib/soundwave', $cassette_dir]:
    ensure => directory,
    owner  => 'root',
    group  => $cassette_group,
    mode   => '0770',
  }

  # A cassette reading files rather than an API needs somewhere for them to be
  # dropped. cassette_group lets whatever copies them in write there.
  $_export_dirs = [
    ($nessus_cassette and $nessus_url =~ Undef).bool2str($nessus_export_dir, ''),
    ($rapid7_cassette and $rapid7_url =~ Undef).bool2str($rapid7_export_dir, ''),
  # One folder can serve both cassettes, and one Soundwave already manages is
  # left to that resource; a second declaration would stop the catalogue.
  ].filter |$d| { !($d in ['', '/var/lib/soundwave', '/var/lib/soundwave/exports', $cassette_dir]) }.unique
  # Only the default parent is Soundwave's to create. An export directory set
  # elsewhere gets managed itself, never whatever it sits in.
  if $_export_dirs.any |$d| { $d =~ /^\/var\/lib\/soundwave\/exports\// } {
    file { '/var/lib/soundwave/exports':
      ensure => directory,
      owner  => 'root',
      group  => $cassette_group,
      mode   => '0770',
    }
  }
  file { $_export_dirs:
    ensure => directory,
    owner  => 'root',
    group  => $cassette_group,
    mode   => '0770',
  }

  # cassette_group lets whatever copies the feeds in write there.
  if $threat_intel != 'off' and !($threat_intel_dir in (['/var/lib/soundwave', $cassette_dir] + $_export_dirs)) {
    file { $threat_intel_dir:
      ensure => directory,
      owner  => 'root',
      group  => $cassette_group,
      mode   => '0770',
    }
  }

  $_threat_intel_dirs = $threat_intel ? { 'off' => [], default => [$threat_intel_dir] }
  if $msrc != 'off' and !($msrc_dir in (['/var/lib/soundwave', $cassette_dir] + $_threat_intel_dirs + $_export_dirs)) {
    file { $msrc_dir:
      ensure => directory,
      owner  => 'root',
      group  => $cassette_group,
      mode   => '0770',
    }
  }

  if $run_in_venv {
    python::pyvenv { 'soundwave-env':
      ensure     => present,
      version    => $python_version_install,
      systempkgs => true,
      venv_dir   => "${install_path}/python/env",
      require    => Class['python'],
    }
    $python_path = "${install_path}/python/env/bin/python3"
    python::requirements { "${install_path}/python/requirements.txt":
      virtualenv => "${install_path}/python/env",
      require    => File["${install_path}/python/requirements.txt"],
    }
  } else {
    $python_path = '/usr/bin/python3'
    python::requirements { "${install_path}/python/requirements.txt":
      require => File["${install_path}/python/requirements.txt"],
    }
  }

  # [Install] is what lets systemd enable the timer. Without it the unit is
  # static: Puppet's active => true starts it, but after a reboot nothing does
  # until the next agent run.
  $_timer = @("EOT")
    [Timer]
    OnCalendar=${sync_schedule}
    Persistent=true
    Unit=soundwave.service

    [Install]
    WantedBy=timers.target
    | EOT

  # Each enabled cassette writes its file, then Soundwave merges every cassette
  # in the directory and pushes. The cassettes carry a leading -, so one that
  # fails leaves its previous file in place and the push still goes: a Vuls
  # problem must not hold back Greenbone's findings, or the other way round.
  # Staleness is per cassette, and its alert is what reports the failure.
  $_openvas_step = $openvas_cassette ? {
    true    => "ExecStart=-${python_path} ${install_path}/python/src/cassettes/openvas.py\n",
    default => '',
  }
  $_vuls_step = $vuls_cassette ? {
    true    => "ExecStart=-${python_path} ${install_path}/python/src/cassettes/vuls.py --results-dir=${vuls_results_dir} --complete-file=${vuls_complete_file} --config=${vuls_config} --windows-config=${vuls_windows_config} --database=${vuls_database} --out=${cassette_dir}/vuls.json\n",
    default => '',
  }
  $_nessus_step = $nessus_cassette ? {
    true    => "ExecStart=-${python_path} ${install_path}/python/src/cassettes/nessus.py\n",
    default => '',
  }
  $_rapid7_step = $rapid7_cassette ? {
    true    => "ExecStart=-${python_path} ${install_path}/python/src/cassettes/rapid7.py\n",
    default => '',
  }
  $_ratchet_step = $ratchet_cassette ? {
    true    => "ExecStart=-${python_path} ${install_path}/python/src/cassettes/ratchet.py\n",
    default => '',
  }
  $_service = @("EOT")
    [Service]
    Type=oneshot
    ${_openvas_step}${_vuls_step}${_nessus_step}${_rapid7_step}${_ratchet_step}ExecStart=${python_path} ${install_path}/python/src/soundwave.py
    | EOT

  systemd::timer { 'soundwave.timer':
    ensure          => present,
    service_unit    => 'soundwave.service',
    service_content => $_service,
    active          => true,
    enable          => true,
    timer_content   => $_timer,
    require         => [File[$install_path], File[$cassette_dir]],
  }

  # The token is minted here and renewed in place, and Soundwave reads the file
  # each run, so a renewal needs no restart and the token never reaches the
  # catalogue.
  if $token_password =~ NotUndef {
    rbac_token { "soundwave-${trusted['certname']}":
      ensure      => present,
      login       => $token_login,
      password    => $token_password,
      lifetime    => $token_lifetime,
      renew_after => $token_renew_after,
      description => "Soundwave on ${trusted['certname']}",
      token_file  => $token_file,
      server      => pick($token_server, $_pe_host),
      port        => $token_port,
      require     => File["${install_path}/python"],
      before      => Systemd::Timer['soundwave.timer'],
    }
  }

  # Both files hold secrets (the PE token, the GMP credentials, any scanner API
  # keys), so root only.
  file { "${install_path}/python/config.ini":
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0600',
    content => epp('soundwave/config.epp',
      {
        'sync_schedule'           => $sync_schedule,
        'python_path'             => $python_path,
        'cert_name'               => $trusted['certname'],
        'pe_token'                => $pe_token,
        'token_file'              => if $token_password =~ NotUndef { $token_file },
        'pe_host'                 => $_pe_host,
        'transformer_id'          => fqdn_uuid($trusted['certname']),
        'transformer_name'        => $transformer_name,
        'transformer_description' => $transformer_description,
        'post_body_filepath'      => $post_body_filepath,
        'gmp_config_file'         => $gmp_config_file,
        'compose_file'            => $compose_file,
        'gmp_service'             => $gmp_service,
        'gmp_socket_path'         => $gmp_socket_path,
        'scan_name'               => $scan_name,
        'docker_cmd'              => $docker_cmd,
        'gmp_timeout'             => $gmp_timeout,
        'host_map_file'           => $_host_map_file,
        'metrics_file'            => $metrics_file,
        'cassette_dir'            => $cassette_dir,
        'min_confidence'          => $min_confidence,
        'correlate'               => $correlate,
        'compose_findings'        => $compose_findings,
        'correlation_exceptions'  => $correlation_exceptions,
        'threat_intel'            => $threat_intel,
        'threat_intel_dir'        => $threat_intel_dir,
        'threat_intel_in_vr'      => $threat_intel_in_vr,
        'kev_url'                 => $kev_url,
        'epss_url'                => $epss_url,
        'msrc'                    => $msrc,
        'msrc_dir'                => $msrc_dir,
        'msrc_months'             => $msrc_months,
        'msrc_url'                => $msrc_url,
        'findings_api_host'       => $findings_api_host,
        'findings_api_port'       => $findings_api_port,
        'nessus_url'              => $nessus_url,
        'nessus_access_key'       => $nessus_access_key,
        'nessus_secret_key'       => $nessus_secret_key,
        'nessus_scans'            => $nessus_scans,
        'nessus_ca_cert'          => $nessus_ca_cert,
        'nessus_export_dir'       => $nessus_export_dir,
        'ratchet_url'             => $ratchet_url,
        'rapid7_url'              => $rapid7_url,
        'rapid7_username'         => $rapid7_username,
        'rapid7_password'         => $rapid7_password,
        'rapid7_report'           => $rapid7_report,
        'rapid7_ca_cert'          => $rapid7_ca_cert,
        'rapid7_export_dir'       => $rapid7_export_dir,
        'rapid7_timezone'         => $rapid7_timezone,
        'export_timeout'          => $export_timeout,
    }).node_encrypt::secret,
    require => File[$install_path],
  }

  # gvm-cli reads its GMP credentials from this file, bind-mounted read-only
  # into the gvm-tools run, so the password never appears in a process argv.
  # gvm-tools parses it with an interpolating ConfigParser, so the template
  # writes a literal % as %%. Without the openvas cassette nothing reads it, so
  # any credentials an earlier run left are removed.
  if $openvas_cassette {
    file { $gmp_config_file:
      ensure  => file,
      owner   => 'root',
      group   => 'root',
      mode    => '0600',
      content => epp('soundwave/gvm-tools.conf.epp',
        {
          'gmp_username' => $_gmp_username,
          'gmp_password' => $_gmp_password,
      }).node_encrypt::secret,
      require => File["${install_path}/python"],
    }
  } else {
    file { $gmp_config_file:
      ensure => absent,
    }
  }
}
