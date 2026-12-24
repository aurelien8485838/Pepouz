package org.json;
// JSON/network distribution is deliberately outside this offline handoff test.
public class JSONObject {
    public JSONObject(String raw)throws JSONException{throw new AssertionError("unexpected metadata request");}
    public Object get(String key)throws JSONException{throw new AssertionError("unexpected JSON field");}
    public JSONArray getJSONArray(String key)throws JSONException{throw new AssertionError("unexpected JSON array");}
}
