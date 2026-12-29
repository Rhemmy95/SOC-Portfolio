<?php
declare(strict_types=1);
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
function stop(int $code):never {http_response_code($code);exit;}
function h($s){return htmlspecialchars((string)$s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$url=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
$method=$_SERVER['REQUEST_METHOD'];
$db=new PDO('sqlite:/data/covain.db',null,null,[PDO::ATTR_TIMEOUT=>4]);
if($url==='/health'){
 $db->query('SELECT count(*) FROM tickets');
 header('Content-Type: application/json');exit('{"group":"G3","service":"Exposure Management","status":"ok"}');
}
$user=$_SERVER['HTTP_X_RETAIL_IDENTITY']??'';
$gate=trim((string)file_get_contents('/gate'));
if(!$user||!$gate||!hash_equals($gate,$_SERVER['HTTP_X_RETAIL_GATE']??''))stop(403);
function audit($event,$extra=[]){
 global $user,$url,$method;
 apache_setenv($event==='http'?'COVHTTP':'COVAUDIT',json_encode(['application'=>'corvane','brand'=>'Covain','timestamp'=>gmdate('c'),'group'=>'G3','service'=>'Exposure Management','event'=>$event,'actor'=>$user,'source'=>$_SERVER['HTTP_X_RETAIL_SOURCE']??'','method'=>$method,'route'=>$url,'status'=>http_response_code()]+$extra,JSON_INVALID_UTF8_SUBSTITUTE));
}
register_shutdown_function(fn()=>audit('http'));
session_name('COVG3');
session_start(['cookie_secure'=>true,'cookie_httponly'=>true,'cookie_samesite'=>'Strict','use_strict_mode'=>true,'save_path'=>'/tmp']);
if(($_SESSION['user']??'')!==$user||($_SESSION['until']??0)<time()){
 if($method!=='GET')stop(403);
 session_regenerate_id(true);
 $_SESSION=['user'=>$user,'csrf'=>bin2hex(random_bytes(32)),'until'=>time()+3600];
 audit('login_success');
}
$csrf=$_SESSION['csrf'];
$clients=['Aster Freight','Beacon Learning','Cedar Energy'];
$areas=['Managed web security','Access assurance','Network exposure'];
$plans=['Record the patch owner and maintenance window.','Document privilege review and approval.','Check the approved service boundary and residual risk.'];
$states=['Open','Plan ready','Ready for retest'];
function num($key,$max){$v=filter_input(INPUT_POST,$key,FILTER_VALIDATE_INT);if(!is_int($v)||$v<0||$v>$max)stop(400);return $v;}
if($method==='POST'){
 if(!is_string($_POST['csrf']??null)||!hash_equals($csrf,$_POST['csrf'])){audit('csrf_rejected');stop(403);}
 if($url==='/logout'){audit('logout');session_destroy();header('Location: /outpost.goauthentik.io/sign_out',true,303);exit;}
 if($url!=='/action')stop(404);
 $now=gmdate('Y-m-d H:i');
 if(isset($_POST['ticket'])){
  $id=num('ticket',PHP_INT_MAX);
  $q=$db->prepare('UPDATE tickets SET phase=phase+1,stamp=? WHERE id=? AND owner=? AND phase=?');
  $q->execute([$now,$id,$user,num('phase',1)]);
  if($q->rowCount()!==1)stop(409);
 }else{
  $client=num('client',2);
  $priority=['Routine','Priority','Urgent'][num('priority',2)];
  $db->prepare('INSERT INTO tickets(owner,client,service,phase,stamp,ref) VALUES(?,?,?,0,?,?)')->execute([$user,$client,num('service',2),$now,$priority]);
  $id=$db->lastInsertId();$_SESSION['client']=$client;
 }
 audit('service_ticket',['record_id'=>$id]);
 $_SESSION['notice']="Ticket G3-$id saved";
 header('Location: /',true,303);exit;
}
if($method!=='GET'||$url!=='/')stop(404);
$q=$db->prepare('SELECT * FROM tickets WHERE owner=? ORDER BY id DESC LIMIT 30');
$q->execute([$user]);$rows=$q->fetchAll(PDO::FETCH_ASSOC);
?>
<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Covain | Exposure Management</title>
<style>:root{--accent:#bfbaff}<?php readfile(__DIR__.'/desk.css');?></style>
<header><nav><strong>◇ Covain</strong><span><?=h($user)?></span><form method=post action=/logout><input type=hidden name=csrf value="<?=$csrf?>"><button>Sign out</button></form></nav>
<section><small>03 / Exposure register</small><h1>Exposure Management</h1><p>Set priorities, plan fixes and track readiness for retest.</p></section></header>
<main><?php if(isset($_SESSION['notice'])){echo '<mark>'.h($_SESSION['notice']).'</mark>';unset($_SESSION['notice']);}?>
<form action=/action method=post><input type=hidden name=csrf value="<?=$csrf?>">
<div class=row><label for=client>Client</label><select name=client id=client><?php foreach($clients as $i=>$c):?><option value="<?=$i?>" <?=($_SESSION['client']??0)===$i?'selected':''?>><?=$c?></option><?php endforeach?></select>
<label for=priority>Priority</label><select id=priority name=priority><option value=0>Routine</option><option value=1>Priority</option><option value=2>Urgent</option></select></div>
<div class=grid><?php foreach($areas as $i=>$area):?><article><small>Control 0<?=$i+1?></small><h3><?=$area?></h3><p><?=$plans[$i]?></p><button name=service value="<?=$i?>">Open review +</button></article><?php endforeach?></div></form>
<h2>My remediation register</h2>
<?php foreach($rows as $r):?><div class="row queue"><div><small>G3-<?=$r['id']?> · <?=h($r['ref']??'Routine')?> · <?=h($r['stamp'])?> UTC</small><h3><?=$clients[$r['client']]?> / <?=$areas[$r['service']]?></h3></div><b><?=$states[$r['phase']]?></b>
<?php if($r['phase']<2):?><form action=/action method=post><input type=hidden name=csrf value="<?=$csrf?>"><input type=hidden name=phase value="<?=$r['phase']?>"><button name=ticket value="<?=$r['id']?>"><?=$states[$r['phase']+1]?> →</button></form><?php endif?></div><?php endforeach?>
<footer>Latest 30 personal reviews · Record validation evidence in DFIR-IRIS. Changes here do not modify client systems.</footer></main></html>
