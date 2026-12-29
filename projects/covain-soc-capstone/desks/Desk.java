import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.sql.*;
import java.io.*;
import jakarta.servlet.http.*;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.*;
import org.apache.tomcat.util.http.Rfc6265CookieProcessor;
import com.google.gson.Gson;

public class Desk extends HttpServlet {
 static String[] clients={"Aster Freight","Beacon Learning","Cedar Energy"},
 areas={"Incident coordination","Evidence preservation","Client communications"},
 hints={"Assign the lead and triage business impact.","Track evidence ownership and custody.","Prepare a client update and request a decision."},
 states={"Received","In review","Brief prepared"};
 static String css,gate;
 static Gson json=new Gson();
 public static void main(String[] args)throws Exception{
  css=Files.readString(Path.of("desk.css"));
  gate=Files.readString(Path.of("/gate")).strip();
  if(gate.isBlank())throw new IllegalStateException();
  Class.forName("org.sqlite.JDBC");
  Tomcat t=new Tomcat();
  t.setBaseDir("/tmp/catalina");
  var c=t.getConnector();
  c.setPort(8080);c.setScheme("https");c.setSecure(true);
  c.setProperty("SSLEnabled","true");c.setProperty("maxThreads","12");c.setProperty("minSpareThreads","1");
  c.setProperty("maxConnections","80");c.setMaxPostSize(8192);
  var ssl=new SSLHostConfig();
  var cert=new SSLHostConfigCertificate(ssl,SSLHostConfigCertificate.Type.UNDEFINED);
  cert.setCertificateFile("/data/tls.crt");cert.setCertificateKeyFile("/data/tls.key");
  ssl.addCertificate(cert);c.addSslHostConfig(ssl);
  var ctx=t.addContext("","/app");
  var cookies=new Rfc6265CookieProcessor();cookies.setSameSiteCookies("strict");ctx.setCookieProcessor(cookies);
  ctx.setUseHttpOnly(true);ctx.setSessionCookieName("COVG2");
  var mgr=new org.apache.catalina.session.StandardManager();mgr.setPathname(null);ctx.setManager(mgr);
  Tomcat.addServlet(ctx,"desk",new Desk());ctx.addServletMappingDecoded("/","desk");
  t.start();t.getServer().await();
 }
 static String esc(String s){return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;");}
 static void audit(HttpServletRequest r,String e,int status,long id){
  var m=new HashMap<String,Object>();m.put("timestamp",Instant.now().toString());m.put("application","corvane");m.put("brand","Covain");m.put("group","G2");m.put("service","Incident Response");m.put("event",e);m.put("actor",r.getHeader("X-Retail-Identity"));m.put("source",r.getHeader("X-Retail-Source"));m.put("route",r.getRequestURI());m.put("method",r.getMethod());m.put("status",status);if(id>0)m.put("record_id",id);System.out.println(json.toJson(m));
 }
 static int num(HttpServletRequest r,String k,int max){
  int x=Integer.parseInt(r.getParameter(k));if(x<0||x>max)throw new NumberFormatException();return x;
 }
 static void redirect(HttpServletResponse p,String url){p.setStatus(303);p.setHeader("Location",url);}
 protected void service(HttpServletRequest r,HttpServletResponse p)throws IOException{
  String path=r.getRequestURI(),u=r.getHeader("X-Retail-Identity"),key=r.getHeader("X-Retail-Gate");
  boolean health=path.equals("/health"),post=r.getMethod().equals("POST");
  p.setHeader("Cache-Control","no-store");p.setHeader("X-Content-Type-Options","nosniff");
  p.setHeader("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
  if(!health&&(u==null||u.isBlank()||key==null||!MessageDigest.isEqual(key.getBytes(StandardCharsets.UTF_8),gate.getBytes(StandardCharsets.UTF_8)))){p.sendError(403);return;}
  if(!post&&!r.getMethod().equals("GET")){p.sendError(405);return;}
  try(var db=DriverManager.getConnection("jdbc:sqlite:/data/covain.db")){
   if(health){try(var q=db.createStatement()){q.executeQuery("SELECT count(*) FROM tickets").close();}
    p.setContentType("application/json");p.getWriter().print(json.toJson(Map.of("group","G2","service","Incident Response","status","ok")));return;}
   var session=r.getSession();
   if(!u.equals(session.getAttribute("user"))){
    session.invalidate();if(post){p.sendError(403);return;}
    session=r.getSession();session.setMaxInactiveInterval(3600);session.setAttribute("user",u);session.setAttribute("csrf",UUID.randomUUID().toString());audit(r,"login_success",200,0);
   }
   String csrf=(String)session.getAttribute("csrf");
   if(post){
    if(csrf==null||!csrf.equals(r.getParameter("csrf"))){audit(r,"csrf_rejected",403,0);p.sendError(403);return;}
    if(path.equals("/logout")){audit(r,"logout",303,0);session.invalidate();redirect(p,"/outpost.goauthentik.io/sign_out");return;}
    if(!path.equals("/action")){p.sendError(404);return;}
    long id;String stamp=LocalDateTime.now(ZoneOffset.UTC).toString().substring(0,16).replace('T',' ');
    if(r.getParameter("ticket")!=null){
     id=Long.parseLong(r.getParameter("ticket"));
     try(var q=db.prepareStatement("UPDATE tickets SET phase=phase+1,stamp=? WHERE id=? AND owner=? AND phase=?")){
      q.setString(1,stamp);q.setLong(2,id);q.setString(3,u);q.setInt(4,num(r,"phase",1));
      if(q.executeUpdate()!=1){p.sendError(409);return;}
     }
    }else{
     int client=num(r,"client",2);
     try(var q=db.prepareStatement("INSERT INTO tickets(owner,client,service,phase,stamp,ref) VALUES(?,?,?,0,?,?) RETURNING id")){
      q.setString(1,u);q.setInt(2,client);q.setInt(3,num(r,"service",2));q.setString(4,stamp);
      q.setString(5,new String[]{"Standard","High","Critical"}[num(r,"impact",2)]);
      try(var result=q.executeQuery()){result.next();id=result.getLong(1);}
     }
     session.setAttribute("client",client);
    }
    audit(r,"service_ticket",303,id);session.setAttribute("notice","Ticket G2-"+id+" saved");redirect(p,"/");return;
   }
   if(!path.equals("/")){p.sendError(404);return;}
   p.setContentType("text/html;charset=UTF-8");var o=p.getWriter();
   String token="<input type=hidden name=csrf value='"+csrf+"'>";
   o.print("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Covain | Incident Response</title><style>:root{--accent:#ffbd89}"+css+"</style><header><nav><strong>◇ Covain</strong><span>"+esc(u)+"</span><form method=post action=/logout>"+token+"<button>Sign out</button></form></nav><section><small>02 / Response desk</small><h1>Incident Response</h1><p>Coordinate the response, preserve evidence and prepare the client brief.</p></section></header><main>");
   if(session.getAttribute("notice")!=null){o.print("<mark>"+esc(session.getAttribute("notice").toString())+"</mark>");session.removeAttribute("notice");}
   o.print("<form action=/action method=post>"+token+"<div class=row><label for=client>Client</label><select name=client id=client>");
   for(int i=0;i<3;i++)o.print("<option value="+i+(Integer.valueOf(i).equals(session.getAttribute("client"))?" selected":"")+">"+clients[i]+"</option>");
   o.print("</select><label for=impact>Business impact</label><select id=impact name=impact><option value=0>Standard</option><option value=1>High</option><option value=2>Critical</option></select></div><div class=grid>");
   for(int i=0;i<3;i++)o.print("<article><small>Workstream 0"+(i+1)+"</small><h3>"+areas[i]+"</h3><p>"+hints[i]+"</p><button name=service value="+i+">Start response +</button></article>");
   o.print("</div></form><h2>My incident queue</h2>");
   try(var q=db.prepareStatement("SELECT * FROM tickets WHERE owner=? ORDER BY id DESC LIMIT 30")){
    q.setString(1,u);try(var rows=q.executeQuery()){while(rows.next()){
     int phase=rows.getInt("phase");long id=rows.getLong("id");
     o.print("<div class='row queue'><div><small>G2-"+id+" · "+esc(Objects.toString(rows.getString("ref"),"Standard"))+" · "+esc(rows.getString("stamp"))+" UTC</small><h3>"+clients[rows.getInt("client")]+" / "+areas[rows.getInt("service")]+"</h3></div><b>"+states[phase]+"</b>");
     if(phase<2)o.print("<form method=post action=/action>"+token+"<input type=hidden name=phase value="+phase+"><button name=ticket value="+id+">"+(phase==0?"Begin review":"Mark brief prepared")+" →</button></form>");
     o.print("</div>");
    }}
   }
   o.print("<footer>Latest 30 personal tickets · Record decisions in DFIR-IRIS. No client messages are sent.</footer></main></html>");
  }catch(NumberFormatException ex){p.sendError(400);}catch(SQLException ex){System.err.println("Database error "+ex.getErrorCode());p.sendError(503);}
  finally{if(!health)audit(r,"http",p.getStatus(),0);}
 }
}
