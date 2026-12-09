<?php

require_once(INCLUDE_DIR.'/class.plugin.php');
require_once(INCLUDE_DIR.'/class.forms.php');

class AuthMixConfig extends PluginConfig {

    function translate() {
        if (!method_exists('Plugin', 'translate')) {
            return array(
                function($x) { return $x; },
                function($x, $y, $n) { return $n != 1 ? $y : $x; },
            );
        }
        return Plugin::translate('auth-mix');
    }

    function getOptions() {
        list($__, $_N) = self::translate();
        return array(
            'passthru' => new SectionBreakField(array(
                'label' => $__('HTTP Passthru'),
                'hint' => $__('If REMOTE_USER is provided by the web server,
                    local users with matching usernames are signed in directly'),
            )),
            'ldap' => new SectionBreakField(array(
                'label' => $__('LDAP / Active Directory'),
                'hint' => $__('Used for manual authentication and user self-lookup
                    without service credentials'),
            )),
            'domain' => new TextboxField(array(
                'label' => $__('Default Domain'),
                'hint' => $__('Default domain used in authentication and searches'),
                'configuration' => array('size'=>40, 'length'=>60),
                'validators' => array(
                function($self, $val) use ($__) {
                    if ($val && strpos($val, '.') === false)
                        $self->addError(
                            $__('Fully-qualified domain name is expected'));
                }),
            )),
            'dns' => new TextboxField(array(
                'label' => $__('DNS Servers'),
                'hint' => $__('(optional) DNS servers to query about AD servers'),
                'configuration' => array('size'=>40),
                'validators' => array(
                function($self, $val) use ($__) {
                    if (!$val) return;
                    $servers = explode(',', $val);
                    foreach ($servers as $s) {
                        if (!Validator::is_ip(trim($s)))
                            $self->addError(sprintf(
                                $__('%s: Expected an IP address'), $s));
                    }
                }),
            )),
            'servers' => new TextareaField(array(
                'id' => 'servers',
                'label' => $__('LDAP servers'),
                'configuration' => array('html'=>false, 'rows'=>2, 'cols'=>40),
                'hint' => $__('Use "server" or "server:port". Place one server entry per line'),
            )),
            'tls' => new BooleanField(array(
                'id' => 'tls',
                'label' => $__('Use TLS'),
                'configuration' => array(
                    'desc' => $__('Use TLS to communicate with the LDAP server'))
            )),
            'search_base' => new TextboxField(array(
                'label' => $__('Search Base'),
                'hint' => $__('Used when searching for users'),
                'configuration' => array('size'=>70, 'length'=>120),
            )),
            'schema' => new ChoiceField(array(
                'label' => $__('LDAP Schema'),
                'hint' => $__('Layout of the user data in the LDAP server'),
                'default' => 'auto',
                'choices' => array(
                    'auto' => '— '.$__('Automatically Detect').' —',
                    'msad' => 'Microsoft® Active Directory',
                    '2307' => 'Posix Account (rfc 2307)',
                ),
            )),
            'auth' => new SectionBreakField(array(
                'label' => $__('Authentication Modes'),
                'hint' => $__('Authentication modes for clients and staff
                    members can be enabled independently'),
            )),
            'auth-staff' => new BooleanField(array(
                'label' => $__('Staff Authentication'),
                'default' => true,
                'configuration' => array(
                    'desc' => $__('Enable staff authentication')
                )
            )),
            'auth-client' => new BooleanField(array(
                'label' => $__('Client Authentication'),
                'default' => true,
                'configuration' => array(
                    'desc' => $__('Enable client authentication')
                )
            )),
        );
    }

    function pre_save(&$config, &$errors) {
        list($__, $_N) = self::translate();
        global $ost, $msg;

        if ($ost && !extension_loaded('ldap')) {
            $ost->setWarning($__('LDAP extension is not available'));
            $errors['err'] = $__('LDAP extension is not available. Please
                install or enable the `php-ldap` extension on your web
                server');
            return;
        }

        if (!$config['domain'] && !$config['servers']) {
            $this->getForm()->getField('servers')->addError(
                $__("Specify either an Active Directory domain or LDAP servers"));
            $errors['err'] = $__('LDAP configuration is incomplete');
        }

        if (!$errors)
            $msg = $__('Configuration updated successfully');

        return !$errors;
    }
}

?>
