<?php

declare(strict_types=1);

namespace CF;

/** Historical substring matching for applications migrating from 0.x. */
final class LegacySignatures
{
    private const TABLE = [
        'SQL' => [
            "'",
            '´',
            'SELECT FROM',
            'SELECT * FROM',
            'ONION',
            'union',
            'UNION',
            'TRUNCATE TABLE',
            'INSERT INTO',
            'UDPATE users SET',
            'WHERE username',
            'DROP TABLE',
            '0x50',
            'mid((select',
            'union(((((((',
            'concat(0x',
            'concat(',
            'OR boolean',
            'or HAVING',
            "OR '1",
            '0x3c62723e3c62723e3c62723e',
            '0x3c696d67207372633d22',
            '+#1q%0AuNiOn all#qa%0A#%0AsEleCt',
            'unhex(hex(Concat(',
            'Table_schema,0x3e,',
            '0x00',
            '0x08',
            '0x09',
            '0x0a',
            '0x0d',
            '0x1a',
            '0x22',
            '0x25',
            '0x27',
            '0x5c',
            '0x5f'
        ],
        'XSS' => [
            '<img',
            'img>',
            'style=',
            '<table',
            '<td',
            '<tr',
            '<b',
            '<font',
            '<br',
            '</br',
            '<a',
            'href',
            '<h',
            '<image',
            'document.cookie',
            'onerror()',
            'script>',
            '<script',
            'alert(',
            'window.',
            'String.fromCharCode(',
            'javascript:',
            'onmouseover="',
            '<BODY onload',
            '<style',
            'svg onload',
            'onclick='
        ],
    ];

    public static function matches(string $type, string $value): bool
    {
        $value = str_replace(["can't", "don't", '<3'], ['cannot', 'do not', ':heart:'], $value);
        foreach (self::TABLE[$type] as $marker) {
            if (stripos($value, $marker) !== false) {
                return true;
            }
        }
        return false;
    }
}
