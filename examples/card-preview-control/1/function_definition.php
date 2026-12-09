<?php
function preview_title($input) {
    if (!is_string($input)) return '';
    $card = json_decode($input, true);
    if (!isset($card['preview']['title']) || !is_string($card['preview']['title'])) return '';
    return $card['preview']['title'];
}
