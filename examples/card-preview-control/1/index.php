<?php
require_once __DIR__ . '/function_definition.php';
$title = preview_title(isset($_GET['input']) ? $_GET['input'] : '');
header('Content-Type: text/html; charset=UTF-8');
echo '<h2>', htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), '</h2>';
