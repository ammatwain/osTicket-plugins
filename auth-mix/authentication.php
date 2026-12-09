<?php

function auth_mix_flatten($array) {
    $a = array();
    foreach ($array as $e) {
        if (is_array($e))
            $a = array_merge($a, auth_mix_flatten($e));
        else
            $a[] = $e;
    }
    return $a;
}

function auth_mix_splat($what) {
    return is_array($what) ? auth_mix_flatten($what) : array($what);
}

require_once(INCLUDE_DIR.'class.auth.php');
class AuthMixLDAP {

    static $schemas = array(
        'msad' => array(
            'user' => array(
                'first' => 'givenName',
                'last' => 'sn',
                'full' => 'displayName',
                'email' => 'mail',
                'phone' => 'telephoneNumber',
                'mobile' => false,
                'username' => 'sAMAccountName',
                'dn' => '{username}@{domain}',
                'lookup' => '(&(objectCategory=person)(objectClass=user)({attr}={q}))',
                'search' => '(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={q})(userPrincipalName={q})))',
            ),
        ),
        '2307' => array(
            'user' => array(
                'first' => 'gn',
                'last' => 'sn',
                'full' => array('displayName', 'gecos', 'cn'),
                'email' => 'mail',
                'phone' => 'telephoneNumber',
                'mobile' => 'mobileTelephoneNumber',
                'username' => 'uid',
                'dn' => 'uid={username},{search_base}',
                'lookup' => '(&(objectClass=inetOrgPerson)({attr}={q}))',
                'search' => '(&(objectClass=inetOrgPerson)(|(uid={q})(mail={q})(cn={q})))',
            ),
        ),
    );

    var $config;
    var $type = 'staff';

    function __construct($config, $type='staff') {
        $this->config = $config;
        $this->type = $type;
    }

    static function normalizeUsername($username) {
        $username = trim((string) $username);
        if (strpos($username, '@') !== false)
            list($username) = explode('@', $username, 2);
        elseif (strpos($username, '\\') !== false)
            list($ignore, $username) = explode('\\', $username, 2);
        return trim(strtolower($username));
    }

    static function getPassthruUsername() {
        $username = null;
        if (!empty($_SERVER['REMOTE_USER']))
            $username = $_SERVER['REMOTE_USER'];
        elseif (!empty($_SERVER['REDIRECT_REMOTE_USER']))
            $username = $_SERVER['REDIRECT_REMOTE_USER'];

        return $username ? self::normalizeUsername($username) : null;
    }

    static function getPassthruCandidates() {
        $username = null;
        if (!empty($_SERVER['REMOTE_USER']))
            $username = $_SERVER['REMOTE_USER'];
        elseif (!empty($_SERVER['REDIRECT_REMOTE_USER']))
            $username = $_SERVER['REDIRECT_REMOTE_USER'];

        if (!$username)
            return array();

        $raw = trim(strtolower((string) $username));
        $candidates = array_filter(array($raw, self::normalizeUsername($raw)));
        return array_values(array_unique($candidates));
    }

    static function autodiscover($domain, $dns=array()) {
        require_once(PEAR_DIR.'Net/DNS2.php');
        $q = new Net_DNS2_Resolver();
        if ($dns)
            $q->setServers($dns);

        $servers = array();
        try {
            $r = $q->query('_ldap._tcp.'.$domain, 'SRV');
        } catch (Net_DNS2_Exception $e) {
            return $servers;
        }
        foreach ($r->answer as $srv) {
            $servers[] = array(
                'host' => "{$srv->target}:{$srv->port}",
                'priority' => $srv->priority,
                'weight' => $srv->weight,
            );
        }
        usort($servers, function($a, $b) {
            return ($a['priority'] << 15) - $a['weight']
                - ($b['priority'] << 15) + $b['weight'];
        });
        return $servers;
    }

    function getServers() {
        if (!($servers = $this->config->get('servers'))
                || !($servers = preg_split('/\s+/', trim($servers)))) {
            if ($domain = $this->config->get('domain')) {
                $dns = preg_split('/,?\s+/', $this->config->get('dns'));
                return self::autodiscover($domain, array_filter($dns));
            }
        }
        if ($servers) {
            $hosts = array();
            foreach ($servers as $h)
                if (preg_match('/((ldaps?:\/\/)?([^:]+)):(\d{1,4})/', $h, $matches))
                    $hosts[] = array('host' => $matches[1], 'port' => (int) $matches[4]);
                else
                    $hosts[] = array('host' => $h);
            return $hosts;
        }
        return array();
    }

    function getConnection($force_reconnect=false) {
        static $connection = null;

        if ($connection && !$force_reconnect)
            return $connection;

        require_once('include/Net/LDAP2.php');
        $defaults = array(
            'options' => array(
                'LDAP_OPT_TIMELIMIT' => 5,
                'LDAP_OPT_NETWORK_TIMEOUT' => 5,
            )
        );
        if ($this->config->get('tls'))
            $defaults['starttls'] = true;
        if ($this->config->get('schema') == 'msad') {
            $defaults['options'] += array(
                'LDAP_OPT_PROTOCOL_VERSION' => 3,
                'LDAP_OPT_REFERRALS' => 0,
            );
            putenv('LDAPTLS_REQCERT=never');
        }

        foreach ($this->getServers() as $s) {
            $params = $defaults + $s;
            $c = new Net_LDAP2($params);
            $r = $c->bind();
            if (!PEAR::isError($r)) {
                $connection = $c;
                return $c;
            }
            if (false !== stripos($r->getMessage(), 'anonymous')
                    || false === stripos($r->getMessage(), "Can't contact")) {
                return $c;
            }
        }
        return null;
    }

    function getSchema($connection) {
        $schema = $this->config->get('schema');
        if (!$schema || $schema == 'auto') {
            $dse = $connection->rootDse(array('supportedCapabilities'));
            if (($caps = $dse->getValue('supportedCapabilities'))
                    && in_array('1.2.840.113556.1.4.800', $caps)) {
                $this->config->set('schema', 'msad');
                return 'msad';
            }
        }
        elseif ($schema)
            return $schema;

        return '2307';
    }

    function getSearchBase() {
        $base = $this->config->get('search_base');
        if (!$base && ($domain=$this->config->get('domain')))
            $base = 'dc='.str_replace('.', ',dc=', $domain);
        return $base;
    }

    function getCandidateDns($username, $schema, $domain=false) {
        $config = $this->config;
        $resolved = preg_replace_callback(':\{([^}]+)\}:',
            function($match) use ($username, $domain, $config) {
                switch ($match[1]) {
                case 'username':
                    return $username;
                case 'domain':
                    return $domain;
                case 'search_base':
                    if (!$config->get('search_base'))
                        return 'dc=' . implode(',dc=',
                            explode('.', $config->get('domain')));
                default:
                    return $config->get($match[1]);
                }
            },
            $schema['dn']
        );

        $candidates = array($resolved, $username);
        if ($domain)
            $candidates[] = $username.'@'.$domain;
        return array_values(array_filter(array_unique($candidates)));
    }

    function _getValue($entry, $names) {
        foreach (array_filter(auth_mix_splat($names)) as $n)
            foreach (auth_mix_splat($entry->getValue($n, 'all')) as $val)
                if ($val)
                    return $val;
    }

    function _getUserInfoArray($e, $schema) {
        if (!($first = $this->_getValue($e, $schema['first']))
                || !($last = $this->_getValue($e, $schema['last']))) {
            $name = new PersonsName($this->_getValue($e, $schema['full']));
            $first = $name->getFirst();
            $last = $name->getLast();
        }
        else
            $name = "$first $last";

        return array(
            'username' => $this->_getValue($e, $schema['username']),
            'first' => $first,
            'last' => $last,
            'name' => $name,
            'email' => $this->_getValue($e, $schema['email']),
            'phone' => $this->_getValue($e, $schema['phone']),
            'mobile' => $this->_getValue($e, $schema['mobile']),
            'dn' => $e->dn(),
        );
    }

    function lookupSelf($connection, $schema, $username, $bound_dn) {
        if ($bound_dn && stripos($bound_dn, ',') !== false) {
            $opts = array(
                'scope' => 'base',
                'sizelimit' => 1,
                'attributes' => array_filter(auth_mix_flatten(array(
                    $schema['first'], $schema['last'], $schema['full'],
                    $schema['phone'], $schema['mobile'], $schema['email'],
                    $schema['username'],
                ))),
            );
            $r = $connection->search($bound_dn, '(objectClass=*)', $opts);
            if (!PEAR::isError($r) && $r->count() && $r->current())
                return $this->_getUserInfoArray($r->current(), $schema);
        }

        if (!($base = $this->getSearchBase()))
            return null;

        $r = $connection->search(
            $base,
            str_replace(
                array('{attr}','{q}'),
                array(strpos($username, '@') !== false ? $schema['email'] : $schema['username'], $username),
                $schema['lookup']
            ),
            array(
                'sizelimit' => 1,
                'attributes' => array_filter(auth_mix_flatten(array(
                    $schema['first'], $schema['last'], $schema['full'],
                    $schema['phone'], $schema['mobile'], $schema['email'],
                    $schema['username'], 'dn',
                ))),
            )
        );
        if (!PEAR::isError($r) && $r->count() && $r->current())
            return $this->_getUserInfoArray($r->current(), $schema);

        return null;
    }

    function authenticate($username, $password=null) {
        if (!$password)
            return null;

        $c = $this->getConnection(true);
        if (!$c)
            return null;

        $schema_type = $this->getSchema($c);
        $schema = static::$schemas[$schema_type]['user'];
        $domain = false;
        if ($schema_type == 'msad') {
            if (strpos($username, '\\') !== false)
                list($domain, $username) = explode('\\', $username, 2);
            else
                $domain = $this->config->get('domain');
        }

        $bound_dn = null;
        foreach ($this->getCandidateDns($username, $schema, $domain) as $dn) {
            $r = $c->bind($dn, $password);
            if (!PEAR::isError($r)) {
                $bound_dn = $dn;
                break;
            }
        }
        if (!$bound_dn)
            return null;

        $info = $this->lookupSelf($c, $schema, $username, $bound_dn);
        if (!$info)
            $info = array('username' => self::normalizeUsername($username), 'dn' => $bound_dn);

        return $this->lookupAndSync($info, self::normalizeUsername($username));
    }

    function authenticatePassthru($username) {
        if (!$username)
            return null;

        $normalized = self::normalizeUsername($username);
        if (!$normalized)
            return null;

        $c = $this->getConnection(true);
        if (!$c)
            return null;

        $schema_type = $this->getSchema($c);
        $schema = static::$schemas[$schema_type]['user'];
        if ($schema_type == 'msad') {
            if (strpos($username, '\\') !== false)
                list($domain, $username) = explode('\\', $username, 2);
            elseif (strpos($username, '@') !== false)
                list($username) = explode('@', $username, 2);
        }

        $info = $this->lookupSelf($c, $schema, $username, null);
        if (!$info)
            $info = array('username' => $normalized);

        return $this->lookupAndSync($info, $normalized);
    }

    function lookupAndSync($info, $normalized) {
        switch ($this->type) {
        case 'staff':
            foreach (array($normalized, $info['username']) as $name) {
                if ($name && ($user = StaffSession::lookup($name)) && $user->getId()) {
                    if (!$user instanceof StaffSession)
                        $user = new StaffSession($user->getId());
                    return $user;
                }
            }
            break;
        case 'client':
            $acct = false;
            foreach (array($normalized, $info['username'], $info['email']) as $name) {
                if ($name && ($acct = ClientAccount::lookupByUsername($name)))
                    break;
            }
            if (!$acct)
                return new ClientCreateRequest($this, $normalized, $info);

            if (($client = new ClientSession(new EndUser($acct->getUser())))
                    && !$client->getId())
                return null;

            return $client;
        }
        return null;
    }

    static function setUsernameHint($scope, $username) {
        $key = '_'.$scope;
        if (!isset($_SESSION[$key]['auth']))
            $_SESSION[$key]['auth'] = array();
        $_SESSION[$key]['auth']['username'] = $username;
        if (empty($_POST['username']) && empty($_REQUEST['username'])) {
            $_POST['username'] = $username;
            $_REQUEST['username'] = $username;
        }
    }
}

class StaffAuthMixAuthentication extends StaffAuthenticationBackend
        implements AuthDirectorySearch {

    static $name = /* trans */ "HTTP Passthru + LDAP";
    static $id = "mix.staff";

    function __construct($config) {
        $this->_ldap = new AuthMixLDAP($config, 'staff');
        $this->config = $config;
    }

    function getName() {
        $config = $this->config;
        list($__, $_N) = $config->translate();
        return $config->getName() ?: $__(static::$name);
    }

    function signOn() {
        $candidates = AuthMixLDAP::getPassthruCandidates();
        if (!$candidates)
            return null;

        foreach ($candidates as $username) {
            if (($user = StaffSession::lookup($username)) && $user->getId()) {
                if (!$user instanceof StaffSession)
                    $user = new StaffSession($user->getId());
                return $user;
            }
        }

        AuthMixLDAP::setUsernameHint('staff', $candidates[0]);
        return null;
    }

    function authenticate($username, $password=false, $errors=array()) {
        return $this->_ldap->authenticate($username, $password);
    }

    function lookup($dn) {
        return null;
    }

    function search($query) {
        return array();
    }
}

class ClientAuthMixAuthentication extends UserAuthenticationBackend {
    static $name = /* trans */ "HTTP Passthru + LDAP";
    static $id = "mix.client";

    function __construct($config) {
        $this->_ldap = new AuthMixLDAP($config, 'client');
        $this->config = $config;
    }

    function getName() {
        $config = $this->config;
        list($__, $_N) = $config->translate();
        return $config->getName() ?: $__(static::$name);
    }

    function signOn() {
        $candidates = AuthMixLDAP::getPassthruCandidates();
        if (!$candidates)
            return null;

        foreach ($candidates as $username) {
            if ($acct = ClientAccount::lookupByUsername($username)) {
                if (($client = new ClientSession(new EndUser($acct->getUser())))
                        && $client->getId())
                    return $client;
            }
        }

        foreach ($candidates as $username) {
            $object = $this->_ldap->authenticatePassthru($username);
            if ($object instanceof ClientCreateRequest)
                $object->setBackend($this);
            if ($object)
                return $object;
        }

        AuthMixLDAP::setUsernameHint('client', $candidates[0]);
        return null;
    }

    function authenticate($username, $password=false, $errors=array()) {
        $object = $this->_ldap->authenticate($username, $password);
        if ($object instanceof ClientCreateRequest)
            $object->setBackend($this);
        return $object;
    }
}

require_once(INCLUDE_DIR.'class.plugin.php');
require_once('config.php');
class AuthMixPlugin extends Plugin {
    var $config_class = 'AuthMixConfig';

    function bootstrap() {
        $config = $this->getConfig();
        if ($config->get('auth-staff'))
            StaffAuthenticationBackend::register(new StaffAuthMixAuthentication($config));
        if ($config->get('auth-client'))
            UserAuthenticationBackend::register(new ClientAuthMixAuthentication($config));
    }
}

?>
