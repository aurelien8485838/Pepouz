package fr.bloquepub.app;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.text.NumberFormat;
import java.util.Locale;

/** Pure presentation: no counter mutations, persistence or network traffic. */
final class CounterDisplay {
    private CounterDisplay() {}
    static String exact(long value, Locale locale) {
        return NumberFormat.getIntegerInstance(locale).format(value);
    }
    static String compact(long value, Locale locale) {
        if(value<1000)return exact(value,locale);
        int power=3;
        long remaining=value/1000;
        while(remaining>=1000){remaining/=1000;power+=3;}
        String suffix;
        switch(power){
            case 3:suffix="k";break;
            case 6:suffix="M";break;
            case 9:suffix="Md";break;
            case 12:suffix="×10¹²";break;
            case 15:suffix="×10¹⁵";break;
            default:suffix="×10¹⁸";
        }
        BigDecimal scaled=BigDecimal.valueOf(value).movePointLeft(power);
        int precision=scaled.compareTo(BigDecimal.TEN)<0?2:1;
        NumberFormat fmt=NumberFormat.getNumberInstance(locale);
        fmt.setGroupingUsed(false);
        fmt.setMaximumFractionDigits(precision);
        fmt.setRoundingMode(RoundingMode.DOWN);
        return fmt.format(scaled)+" "+suffix;
    }
}
