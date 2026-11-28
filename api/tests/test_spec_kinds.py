"""More kinds of description: a SOAP service's WSDL, a GraphQL schema file,
a gRPC ``.proto`` (app/specs/wsdl.py, graphql_sdl.py, proto.py) — what each is
read into, that hostile XML is refused, and that what the engine cannot send
is listed and never approved."""

import json
import time
import uuid

import pytest

from app.rbac import Role
from app.specs import graphql_sdl, xmlsafe
from app.specs.parsers import SpecParseError, Where, read

TARGET = Where("soap.example.test", "")


def _fns(parsed) -> dict:
    return {(f.method, f.path): f for f in parsed.functions}


def _params(fn) -> dict:
    return {p["name"]: p for p in fn.params}


# ── WSDL 1.1 ─────────────────────────────────────────────────────────────────

WSDL = """<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions name="Orders" targetNamespace="urn:shop:orders"
    xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
    xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema"
    xmlns:tns="urn:shop:orders">
  <wsdl:types>
    <xsd:schema targetNamespace="urn:shop:orders" elementFormDefault="qualified">
      <xsd:element name="GetOrder">
        <xsd:complexType>
          <xsd:sequence>
            <xsd:element name="orderId" type="xsd:int"/>
            <xsd:element name="include" type="xsd:string" minOccurs="0"/>
          </xsd:sequence>
        </xsd:complexType>
      </xsd:element>
      <xsd:element name="PlaceOrder" type="tns:PlaceOrderType"/>
      <xsd:complexType name="PlaceOrderType">
        <xsd:sequence>
          <xsd:element name="customer" type="tns:Customer"/>
          <xsd:element name="quantity" type="xsd:positiveInteger"/>
          <xsd:element name="gift" type="xsd:boolean" minOccurs="0"/>
        </xsd:sequence>
      </xsd:complexType>
      <xsd:complexType name="Customer">
        <xsd:sequence>
          <xsd:element name="email" type="xsd:string"/>
          <xsd:element name="referrer" type="tns:Customer" minOccurs="0"/>
        </xsd:sequence>
      </xsd:complexType>
    </xsd:schema>
  </wsdl:types>
  <wsdl:message name="GetOrderIn">
    <wsdl:part name="parameters" element="tns:GetOrder"/>
  </wsdl:message>
  <wsdl:message name="PlaceOrderIn">
    <wsdl:part name="parameters" element="tns:PlaceOrder"/>
  </wsdl:message>
  <wsdl:message name="Out"><wsdl:part name="parameters" element="tns:GetOrder"/></wsdl:message>
  <wsdl:portType name="OrdersPort">
    <wsdl:operation name="GetOrder">
      <wsdl:documentation>Returns one order of the
        signed-in customer.</wsdl:documentation>
      <wsdl:input message="tns:GetOrderIn"/><wsdl:output message="tns:Out"/>
    </wsdl:operation>
    <wsdl:operation name="PlaceOrder">
      <wsdl:input message="tns:PlaceOrderIn"/><wsdl:output message="tns:Out"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="OrdersSoap" type="tns:OrdersPort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetOrder">
      <soap:operation soapAction="urn:shop:orders/GetOrder"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input>
    </wsdl:operation>
    <wsdl:operation name="PlaceOrder">
      <soap:operation soapAction="urn:shop:orders/PlaceOrder"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="OrderService">
    <wsdl:port name="OrdersSoapPort" binding="tns:OrdersSoap">
      <soap:address location="ADDRESS"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>
"""


def _wsdl(address: str = "https://soap.example.test/services/orders.asmx") -> bytes:
    return WSDL.replace("ADDRESS", address).encode()


def test_each_operation_of_a_soap_binding_is_a_function() -> None:
    # Told by what it holds: the name says nothing here.
    parsed = read("description.txt", "", _wsdl(), where=TARGET)
    assert parsed.format.value == "wsdl" and parsed.warnings == []
    fns = _fns(parsed)
    assert set(fns) == {
        ("POST", "/services/orders.asmx#GetOrder"),
        ("POST", "/services/orders.asmx#PlaceOrder"),
    }
    get = fns[("POST", "/services/orders.asmx#GetOrder")]
    assert get.name == "GetOrder" and get.transport == "http"
    assert get.business_rules == "Returns one order of the signed-in customer."
    assert get.source_section == "OrderService · OrdersSoapPort"
    # Its SOAPAction, and the envelope with a place for each leaf element.
    assert get.request["kind"] == "soap" and get.request["media"] == "text/xml; charset=utf-8"
    assert get.request["headers"] == {"SOAPAction": '"urn:shop:orders/GetOrder"'}
    assert get.request["template"] == (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">\n'
        "  <soap:Body>\n"
        '    <GetOrder xmlns="urn:shop:orders">\n'
        "      <orderId>{{orderId}}</orderId>\n"
        "      <include>{{include}}</include>\n"
        "    </GetOrder>\n"
        "  </soap:Body>\n"
        "</soap:Envelope>"
    )
    fields = _params(get)
    assert fields["orderId"] == {
        "name": "orderId",
        "in": "xml",
        "required": True,
        "type": "integer",
    }
    assert fields["include"]["required"] is False and fields["include"]["type"] == "string"


def test_nested_types_are_followed_and_a_type_that_holds_itself_only_once() -> None:
    place = _fns(read("orders.wsdl", "", _wsdl(), where=TARGET))[
        ("POST", "/services/orders.asmx#PlaceOrder")
    ]
    fields = _params(place)
    assert set(fields) == {"customer.email", "customer.referrer", "quantity", "gift"}
    assert fields["quantity"]["type"] == "integer" and fields["gift"]["type"] == "boolean"
    # Customer holds a Customer: the second is one field, not a tree without end.
    assert fields["customer.referrer"]["type"] == "object"
    assert "<email>{{customer.email}}</email>" in place.request["template"]


def test_the_address_gives_the_path_and_never_the_host() -> None:
    elsewhere = read("o.wsdl", "", _wsdl("http://internal.other.test:8080/ws/orders"), where=TARGET)
    assert {f.path for f in elsewhere.functions} == {"/ws/orders#GetOrder", "/ws/orders#PlaceOrder"}
    assert "internal.other.test" in elsewhere.warnings[0]
    assert not any("other.test" in json.dumps(f.request) for f in elsewhere.functions)
    # A target registered at the service's own path does not have it doubled.
    at_ws = read("o.wsdl", "", _wsdl(), where=Where("soap.example.test", "/services"))
    assert {f.path for f in at_ws.functions} == {"/orders.asmx#GetOrder", "/orders.asmx#PlaceOrder"}


def test_soap_1_2_and_rpc_style_are_read() -> None:
    v12 = (
        WSDL.replace("ADDRESS", "https://soap.example.test/v12")
        .replace("<soap:binding ", "<soap12:binding ")
        .replace("<soap:operation ", "<soap12:operation ")
        .replace("<soap:body ", "<soap12:body ")
        .replace("<soap:address ", "<soap12:address ")
    )
    get = _fns(read("o.wsdl", "", v12.encode(), where=TARGET))[("POST", "/v12#GetOrder")]
    assert get.request["media"] == "application/soap+xml; charset=utf-8"
    assert 'action="urn:shop:orders/GetOrder"' in get.request["headers"]["Content-Type"]
    assert "http://www.w3.org/2003/05/soap-envelope" in get.request["template"]

    rpc = """<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:calc"
      xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:xsd="http://www.w3.org/2001/XMLSchema"
      xmlns:tns="urn:calc">
      <message name="AddIn">
        <part name="a" type="xsd:int"/><part name="b" type="xsd:int"/>
      </message>
      <portType name="Calc">
        <operation name="Add"><input message="tns:AddIn"/></operation>
      </portType>
      <binding name="CalcSoap" type="tns:Calc">
        <soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
        <operation name="Add"><soap:operation soapAction=""/>
          <input><soap:body use="literal" namespace="urn:calc"/></input></operation>
      </binding>
      <service name="CalcService"><port name="p" binding="tns:CalcSoap">
        <soap:address location="/calc"/></port></service>
    </definitions>"""
    (add,) = read("calc.wsdl", "", rpc.encode(), where=TARGET).functions
    assert add.path == "/calc#Add" and set(_params(add)) == {"a", "b"}
    assert '<ns:Add xmlns:ns="urn:calc">' in add.request["template"]
    assert "<a>{{a}}</a>" in add.request["template"]


BOMB = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
 <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
 <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
 <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><documentation>&lol9;</documentation></definitions>
"""


def test_an_entity_bomb_is_refused_before_anything_expands() -> None:
    started = time.monotonic()
    with pytest.raises(SpecParseError) as refused:
        read("bomb.wsdl", "", BOMB.encode(), where=TARGET)
    assert time.monotonic() - started < 2.0
    assert "document type" in str(refused.value)


def test_an_external_entity_is_never_fetched_or_read(tmp_path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-FILE-CONTENT")
    for system in (secret.as_uri(), "http://127.0.0.1:9/never-asked"):
        doc = f"""<?xml version="1.0"?>
<!DOCTYPE definitions [ <!ENTITY xxe SYSTEM "{system}"> ]>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><documentation>&xxe;</documentation>
</definitions>"""
        with pytest.raises(SpecParseError) as refused:
            read("xxe.wsdl", "", doc.encode(), where=TARGET)
        assert "document type" in str(refused.value)
        assert "TOP-SECRET" not in str(refused.value)
    # A parameter entity, and a document type that names an outside subset.
    for doc in (
        '<!DOCTYPE d [ <!ENTITY % p SYSTEM "http://127.0.0.1:9/p.dtd"> %p; ]><d/>',
        '<!DOCTYPE d SYSTEM "http://127.0.0.1:9/d.dtd"><d/>',
    ):
        with pytest.raises(xmlsafe.UnsafeXml):
            xmlsafe.parse(doc.encode())
    # The twin: the same document without a document type is read.
    assert xmlsafe.local(xmlsafe.parse(b"<d><e>text</e></d>").tag) == "d"


def test_xml_that_is_too_deep_or_not_a_wsdl_is_refused_in_words() -> None:
    for data, said in (
        (b"<a>" * 5000, "nested deeper"),
        (b"<definitions xmlns='http://schemas.xmlsoap.org/wsdl/'><x>", "not well-formed"),
        (b"<description xmlns='http://www.w3.org/ns/wsdl'/>", "WSDL 2.0"),
        (b"<definitions xmlns='http://schemas.xmlsoap.org/wsdl/'/>", "no operation"),
    ):
        with pytest.raises(SpecParseError) as refused:
            read("x.wsdl", "", data, where=TARGET)
        assert said in str(refused.value)


# ── A GraphQL schema file ────────────────────────────────────────────────────

SDL = '''
# The shop's schema.
schema { query: Root mutation: Changes }

"""What can be read."""
type Root {
  "One user, by name."
  user(name: String!): User
  search(term: String, limit: Int = 10, kinds: [Kind!]): [Item!]!
  version: String @deprecated(reason: "use status")
}

type Changes {
  createNote(input: NoteInput!, pinned: Boolean): Note
  deleteNote(id: ID!): Boolean
}

extend type Root { status(kind: Kind!): String }

input NoteInput { title: String! body: String tags: [String] }
enum Kind { OPEN CLOSED }
type User implements Node & Named @key(fields: "id") { id: ID! name: String }
type Item { id: ID! }
type Note { id: ID! title: String }
interface Node { id: ID! }
interface Named { name: String }
union Thing = User | Item
scalar DateTime
directive @key(fields: String!) repeatable on OBJECT | INTERFACE
'''


def test_a_schema_file_becomes_the_document_an_introspection_answer_holds() -> None:
    schema = graphql_sdl.parse(SDL)
    assert schema["queryType"] == {"name": "Root"} and schema["mutationType"] == {"name": "Changes"}
    types = {t["name"]: t for t in schema["types"]}
    assert types["Kind"]["kind"] == "ENUM"
    assert [v["name"] for v in types["Kind"]["enumValues"]] == ["OPEN", "CLOSED"]
    assert types["NoteInput"]["kind"] == "INPUT_OBJECT" and types["Thing"]["kind"] == "UNION"
    root = {f["name"]: f for f in types["Root"]["fields"]}
    # An extension's fields are the type's.
    assert set(root) == {"user", "search", "version", "status"}
    name = root["user"]["args"][0]
    assert name["type"] == {
        "kind": "NON_NULL",
        "name": None,
        "ofType": {"kind": "SCALAR", "name": "String", "ofType": None},
    }
    assert root["user"]["type"] == {"kind": "OBJECT", "name": "User", "ofType": None}
    kinds = next(a for a in root["search"]["args"] if a["name"] == "kinds")["type"]
    assert kinds["kind"] == "LIST" and kinds["ofType"]["ofType"]["kind"] == "ENUM"

    # What reads a schema reads this one unchanged.
    from app.scanning import graphql_check, graphql_mutations

    fields, mutations = graphql_check.fields_of(schema)
    # ("status" takes no string, so there is nothing of it to ask with a quote.)
    assert {f.name for f in fields} == {"user", "search"} and mutations == 2
    written, left = graphql_mutations.mutations_of(schema)
    assert {m.name for m in written} == {"createNote", "deleteNote"} and left["total"] == 2


def test_a_schema_s_fields_are_listed_and_marked_as_not_the_engine_s_to_send() -> None:
    parsed = read("whatever.txt", "", SDL.encode())  # told by what it holds
    assert parsed.format.value == "graphql" and parsed.schema is not None
    fns = _fns(parsed)
    assert set(fns) == {
        ("QUERY", "user"), ("QUERY", "search"), ("QUERY", "version"), ("QUERY", "status"),
        ("MUTATION", "createNote"), ("MUTATION", "deleteNote"),
    }  # fmt: skip
    assert all(f.transport == "graphql" for f in parsed.functions)
    user = fns[("QUERY", "user")]
    assert user.business_rules == "One user, by name." and user.source_section == "Root"
    assert _params(user)["name"] == {
        "name": "name", "in": "argument", "required": True, "type": "string"
    }  # fmt: skip
    assert _params(fns[("QUERY", "search")])["kinds"]["type"] == "array"
    assert _params(fns[("MUTATION", "createNote")])["input"]["type"] == "object"
    assert any("GraphQL check uses it" in w for w in parsed.warnings)


def test_a_saved_introspection_answer_is_a_schema_file_too() -> None:
    answer = {"data": {"__schema": graphql_sdl.parse(SDL)}}
    parsed = read("introspection.json", "", json.dumps(answer).encode())
    assert parsed.format.value == "graphql"
    assert ("QUERY", "user") in _fns(parsed)
    assert graphql_sdl.load(json.dumps(answer).encode())["queryType"] == {"name": "Root"}


def test_what_is_not_a_schema_is_refused_in_words_and_quickly() -> None:
    for text, said in (
        ("query { user { id } }", "a GraphQL query, not a schema"),
        ("type Query { a: [[[[[[[[[[Int]]]]]]]]]] }", "more lists than are read"),
        ("type Query { a(: Int }", "could not be read"),
        ("type Thing { id: ID }", "no Query and no Mutation"),
        ('type Query { a: Int }\n"""never closed', "never ends"),
        ("type Query { a: Int } \x07", "cannot be read"),
    ):
        started = time.monotonic()
        with pytest.raises(SpecParseError) as refused:
            read("s.graphql", "", text.encode())
        assert said in str(refused.value), text
        assert time.monotonic() - started < 2.0
    with pytest.raises(SpecParseError) as refused:
        read("s.graphql", "", b"type Query { a: Int }\n" + b"#" * graphql_sdl.MAX_SDL_CHARS)
    assert "longer than 2 MB" in str(refused.value)
    # A Markdown page that shows a schema in a code block is still a page.
    page = "# API\n\nGET /health\n\n```graphql\ntype Query { a: Int }\n```\n"
    assert read("notes.md", "", page.encode()).format.value == "markdown"


# ── gRPC ─────────────────────────────────────────────────────────────────────

PROTO = """
// The shop's services.
syntax = "proto3";
package shop.v1;

import "google/protobuf/timestamp.proto";
option go_package = "example.test/shop/v1;shopv1";

/* Orders,
   as a service. */
service Orders {
  option deprecated = false;
  rpc GetOrder (GetOrderRequest) returns (Order);
  rpc Watch (WatchRequest) returns (stream Order) {
    option (google.api.http) = { get: "/v1/orders:watch" };
  }
  rpc Upload (stream Chunk) returns (.shop.v1.Receipt) {}
}

service Health { rpc Check (google.protobuf.Empty) returns (google.protobuf.Empty); }

message GetOrderRequest {
  string order_id = 1;
  repeated string fields = 2 [deprecated = true];
  Filter filter = 3;
  map<string, string> labels = 4;
  oneof by { string email = 5; int64 number = 6; }
  Kind kind = 7;
  reserved 8, 9;
  message Filter { bool open = 1; }
  enum Kind { ANY = 0; OPEN = 1; }
}
message WatchRequest { optional google.protobuf.Timestamp since = 1; }
message Chunk { bytes data = 1; }
message Order { string id = 1; }
message Receipt {}
"""


def test_grpc_methods_are_listed_and_marked_as_not_testable() -> None:
    parsed = read("services.txt", "", PROTO.encode())  # told by what it holds
    assert parsed.format.value == "grpc"
    fns = _fns(parsed)
    assert set(fns) == {
        ("GRPC", "/shop.v1.Orders/GetOrder"),
        ("GRPC", "/shop.v1.Orders/Watch"),
        ("GRPC", "/shop.v1.Orders/Upload"),
        ("GRPC", "/shop.v1.Health/Check"),
    }
    assert all(f.transport == "grpc" for f in parsed.functions)
    assert any("not tested" in w and "a person's to test" in w for w in parsed.warnings)
    get = fns[("GRPC", "/shop.v1.Orders/GetOrder")]
    assert get.name == "Orders.GetOrder" and get.source_section == "shop.v1.Orders"
    assert get.request == {
        "kind": "grpc", "input": "shop.v1.GetOrderRequest", "output": "shop.v1.Order"
    }  # fmt: skip
    fields = _params(get)
    assert set(fields) == {"order_id", "fields", "filter", "labels", "email", "number", "kind"}
    assert fields["order_id"] == {
        "name": "order_id", "in": "message", "required": False, "type": "string"
    }  # fmt: skip
    assert fields["fields"]["type"] == "array" and fields["labels"]["type"] == "object"
    assert fields["number"]["type"] == "integer"
    assert fns[("GRPC", "/shop.v1.Orders/Watch")].business_rules == "A server streaming method."
    assert fns[("GRPC", "/shop.v1.Orders/Upload")].business_rules == "A client streaming method."
    assert fns[("GRPC", "/shop.v1.Orders/Upload")].request["output"] == "shop.v1.Receipt"


def test_a_proto_file_without_a_service_or_past_its_bounds_is_refused() -> None:
    for text, said in (
        ('syntax = "proto3";\nmessage A { string b = 1; }\n', "defines no service"),
        ('syntax = "proto3";\nservice S { rpc A B', "expected"),
        ("service S { rpc A (B) returns (C); }\n" + "message M {" * 100, "deeper than is read"),
        ('syntax = "proto3"; service S { rpc A (B) returns (C); } \x01', "cannot be read"),
    ):
        with pytest.raises(SpecParseError) as refused:
            read("s.proto", "", text.encode())
        assert said in str(refused.value), text


# ── In the catalog ───────────────────────────────────────────────────────────


def _upload(client, target, name: str, content: str) -> dict:
    r = client.post(
        f"/api/targets/{target.id}/specs", files={"file": (name, content.encode(), "text/plain")}
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_what_the_engine_cannot_send_is_listed_and_can_never_be_approved(
    client, make_user, login, make_target, db
) -> None:
    from app.enums import CatalogFunctionStatus
    from app.models import CatalogFunction

    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _upload(client, target, "shop.proto", PROTO)
    assert spec["source_format"] == "grpc" and spec["function_count"] == 4
    assert spec["not_sent_count"] == 4 and "not tested" in spec["warnings"][0]
    assert {f["transport"] for f in spec["functions"]} == {"grpc"}
    one = spec["functions"][0]

    # Approving the catalog approves none of them…
    approved = client.post(f"/api/specs/{spec['id']}/approve", json={})
    assert approved.status_code == 200 and approved.json()["approved_count"] == 0
    assert {f["status"] for f in approved.json()["functions"]} == {"pending"}
    # …and neither does deciding on one.
    r = client.patch(f"/api/functions/{one['id']}", json={"status": "approved"})
    assert r.status_code == 422 and "cannot be approved for a Focus scan" in r.json()["detail"]
    assert client.get(f"/api/targets/{target.id}/catalog").json() == []
    assert not db.query(CatalogFunction).filter_by(status=CatalogFunctionStatus.APPROVED).count()

    # So a Focus plan can never be scoped to one, whoever names its id.
    from app.scanning import focus

    ids = [f.id for f in db.query(CatalogFunction).all()]
    assert focus.focus_scope_endpoints(db, target, ids) == []

    # The twin: a SOAP operation is HTTP, and is approved like any function.
    soap = _upload(client, target, "orders.wsdl", WSDL.replace("ADDRESS", "/ws"))
    assert soap["source_format"] == "wsdl" and soap["not_sent_count"] == 0
    done = client.post(f"/api/specs/{soap['id']}/approve", json={}).json()
    assert done["approved_count"] == 2
    kept = next(f for f in done["functions"] if f["name"] == "GetOrder")
    assert kept["request"]["headers"] == {"SOAPAction": '"urn:shop:orders/GetOrder"'}
    assert kept["transport"] == "http"


def test_a_schema_file_is_kept_with_the_target_and_used_only_once_approved(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    spec = _upload(client, target, "schema.graphql", SDL)
    assert spec["source_format"] == "graphql" and spec["not_sent_count"] == 6
    assert {f["method"] for f in spec["functions"]} == {"QUERY", "MUTATION"}
    # Uploaded, and nobody has approved it: no run is handed it.
    assert graphql_sdl.stored_for(db, target.id) is None
    assert client.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
    db.expire_all()
    schema = graphql_sdl.stored_for(db, target.id)
    assert schema is not None and schema["queryType"] == {"name": "Root"}
    # Another target's schema is not this one's.
    assert graphql_sdl.stored_for(db, uuid.uuid4()) is None
    # A schema that was approved and can no longer be read is no schema.
    from app.models import SpecDocument

    db.query(SpecDocument).filter_by(id=uuid.UUID(spec["id"])).update({"data": b"type {{{"})
    db.commit()
    assert graphql_sdl.stored_for(db, target.id) is None


def test_the_upload_s_answer_carries_the_warnings_of_the_reader(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)  # https://api.example.test
    login(make_user(Role.TESTER))
    doc = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://staging.other.test/api"}],
        "paths": {"/Products": {"get": {}}},
    }
    spec = _upload(client, target, "notes.md", json.dumps(doc))
    assert [f["path"] for f in spec["functions"]] == ["/api/Products"]
    assert "staging.other.test" in spec["warnings"][0]
    # The twin: the target's own host is nothing to warn of.
    doc["servers"] = [{"url": "https://api.example.test/api"}]
    assert _upload(client, target, "notes.md", json.dumps(doc))["warnings"] == []


def test_no_other_way_approves_a_function_the_engine_cannot_send(
    client, make_user, login, make_target, db
) -> None:
    """Not a proposal a person accepts from a model, and not a write that
    forgot to ask: the database holds the rule itself."""
    from sqlalchemy.exc import IntegrityError

    from app.enums import CatalogFunctionStatus
    from app.models import CatalogFunction

    target = make_target(ready=True)
    c = login(make_user(Role.LEAD))
    spec = _upload(client, target, "shop.proto", PROTO)
    proposal = c.post("/api/ai/proposals", json={"agent": "spec", "subject_id": spec["id"]})
    if proposal.status_code < 300 and proposal.json()["proposed"].get("dispositions"):
        c.post(f"/api/ai/proposals/{proposal.json()['id']}/approve")
    db.expire_all()
    assert not db.query(CatalogFunction).filter_by(status=CatalogFunctionStatus.APPROVED).count()

    fn = db.query(CatalogFunction).filter_by(transport="grpc").first()
    fn.status = CatalogFunctionStatus.APPROVED
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    # Excluding one is a decision anybody may still take.
    assert client.patch(f"/api/functions/{fn.id}", json={"status": "excluded"}).status_code == 200


def test_shapes_that_nest_without_end_are_bounded_not_followed() -> None:
    # A .proto choice inside a choice inside a choice…
    nested = "service S { rpc A (M) returns (M); }\nmessage M {" + " oneof x {" * 5000
    with pytest.raises(SpecParseError) as refused:
        read("deep.proto", "", nested.encode())
    assert "deeper than is read" in str(refused.value)
    # An XML body that is a list of lists of lists… of a string.
    schema: dict = {"type": "string"}
    for _ in range(400):
        schema = {"type": "array", "items": schema}
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/deep": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/xml": {
                                "schema": {"type": "object", "properties": {"rows": schema}}
                            }
                        }
                    }
                }
            }
        },
    }
    (fn,) = read("deep.json", "", json.dumps(doc).encode()).functions
    # Nothing an element could be written from: a body, its fields not stated,
    # kept for what it is (an XML document is sent whole: xml_entities.py).
    assert fn.params == [
        {"name": "body", "in": "body", "required": True, "media": "application/xml"}
    ]
